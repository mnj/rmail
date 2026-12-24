//! What each protocol answers while another connection holds one of a
//! mailbox's databases for longer than anybody waits for it.
//!
//! Every test locks a real database file. The requests made meanwhile run at
//! the same time, as each waits for the whole busy timeout.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Request;
use base64::Engine;
use futures_util::future::join_all;
use rmail_common::dav::store as dav_store;
use rmail_common::http::Peer;
use rmail_common::{classifier_store, imap_state};
use rusqlite::Connection;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::api::AppState;
use crate::api::tests::{TestResponse, req, route, state};
use crate::busy::hooks;
use crate::eas::wbxml::{self, Element};

const D: &str = "example.test";
const L: &str = "user";
const USER: &str = "user@example.test";
/// How long a connection waits for a lock.
const WAIT: Duration = Duration::from_secs(5);

/// A lock on a database until this is dropped.
pub(crate) struct Held(Connection);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.execute_batch("ROLLBACK").unwrap();
    }
}

fn hold(path: &Path, begin: &str) -> Held {
    let connection = Connection::open(path).unwrap();
    connection.busy_timeout(Duration::from_secs(60)).unwrap();
    connection.execute_batch(begin).unwrap();
    Held(connection)
}

/// Keep others from writing, as a long import does.
pub(crate) fn hold_writes(path: &Path) -> Held {
    hold(path, "BEGIN IMMEDIATE")
}

/// Keep others from reading as well, as a commit to a slow disk does.
pub(crate) fn hold_all(path: &Path) -> Held {
    hold(path, "BEGIN EXCLUSIVE")
}

/// Readers of a database in WAL mode wait only while it is recovered or
/// replaced. A copy without the log, put in its place, stands in for that.
pub(crate) fn without_log(path: &Path) {
    let copy = path.with_extension("copy");
    Connection::open(path)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    for log in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{log}", path.display()));
    }
    std::fs::rename(copy, path).unwrap();
}

fn turn_on(state: &AppState, settings: &[&str]) {
    let mut conn = rmail_common::settings::open(&state.db_path).unwrap();
    let on = settings
        .iter()
        .map(|key| (key.to_string(), Some(json!(true))));
    rmail_common::settings::write_raw(&mut conn, &on.collect()).unwrap();
}

pub(crate) struct Mailbox {
    _dir: tempfile::TempDir,
    pub state: Arc<AppState>,
    pub uid: u64,
    uidvalidity: u64,
    session: String,
}

impl Mailbox {
    /// One message in INBOX with an attachment, one event and one contact.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = state(&dir);
        turn_on(&state, &["activesync.enabled", "files.enabled"]);
        let root = &state.mail_root;
        imap_state::init_account(root, D, L).unwrap();
        let message = b"From: a@b.test\r\nTo: user@example.test\r\nSubject: Regatta\r\n\
            MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n\
            --x\r\nContent-Type: text/plain\r\n\r\nSailing on Sunday\r\n\
            --x\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=a.csv\r\n\r\n1,2\r\n--x--\r\n";
        let (_, uid) =
            imap_state::append_message(root, D, L, "INBOX", message, vec!["Boats".into()]).unwrap();
        imap_state::create_folder(root, D, L, "Projects").unwrap();
        let conn = rmail_common::jmap::store::open(root, D, L).unwrap();
        let calendar = dav_store::default_calendar(&conn).unwrap();
        let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:e1\r\n\
            DTSTAMP:20261001T000000Z\r\nDTSTART:20261224T100000Z\r\nDTEND:20261224T110000Z\r\n\
            SUMMARY:Regatta\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        dav_store::put(&conn, &calendar, "e1.ics", event, &|_| true)
            .unwrap()
            .unwrap();
        let uidvalidity = imap_state::load_folder(root, D, L, "INBOX")
            .unwrap()
            .0
            .uidvalidity;
        Self {
            _dir: dir,
            session: crate::api::sign_session(&state, USER),
            state,
            uid,
            uidvalidity,
        }
    }

    pub fn index(&self) -> std::path::PathBuf {
        imap_state::state_db_path(&self.state.mail_root, D, L)
    }

    /// Turn labels and suggestions on, with one of each for the message.
    fn classify(&self) -> std::path::PathBuf {
        let root = &self.state.mail_root;
        let conn = classifier_store::open_or_create(root, D, L).unwrap();
        classifier_store::set_prefs(
            &conn,
            &classifier_store::Prefs {
                enabled: true,
                labels_enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        classifier_store::set_labels(&conn, &[("Boats".into(), "Boats".into())], None).unwrap();
        classifier_store::record_suggestion(
            &conn,
            &classifier_store::Suggestion {
                uidvalidity: self.uidvalidity,
                uid: self.uid,
                folder: "Projects".into(),
                score: 0.9,
                method: "knn".into(),
                state: "pending".into(),
                sender: "a@b.test".into(),
                created_at: 1,
            },
        )
        .unwrap();
        classifier_store::store_path(root, D, L)
    }

    pub fn api(&self, method: &str, path: &str, body: Value) -> Request<Body> {
        let cookie = format!("{}={}", crate::api::SESSION_COOKIE, self.session);
        let body = match body {
            Value::Null => String::new(),
            body => body.to_string(),
        };
        req(method, path, body.as_bytes(), Some(cookie))
    }

    /// A request as mail apps make them, with a password.
    pub fn app(&self, method: &str, path: &str, kind: &str, body: Vec<u8>) -> Request<Body> {
        self.app_as("secret", method, path, kind, body)
    }

    fn app_as(
        &self,
        password: &str,
        method: &str,
        path: &str,
        kind: &str,
        body: Vec<u8>,
    ) -> Request<Body> {
        let login = format!("{USER}:{password}");
        let login = base64::engine::general_purpose::STANDARD.encode(login);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "mail.example.test")
            .header("authorization", format!("Basic {login}"))
            .header("content-type", kind)
            .header("depth", "1")
            .header("ms-asprotocolversion", "14.1")
            .body(Body::from(body))
            .unwrap();
        request
            .extensions_mut()
            .insert(Peer(Some("192.0.2.1:40000".parse().unwrap())));
        request
    }

    pub fn jmap(&self, calls: Value) -> Request<Body> {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
                "urn:ietf:params:jmap:contacts", "urn:ietf:params:jmap:calendars"],
            "methodCalls": calls,
        });
        let body = body.to_string().into_bytes();
        self.app("POST", "/jmap/api/", "application/json", body)
    }

    pub fn phone(&self, command: &str, body: &Element) -> Request<Body> {
        let path = format!(
            "{}?Cmd={command}&User={USER}&DeviceId=Dev1&DeviceType=iPhone",
            crate::eas::PATH
        );
        let body = wbxml::encode(body);
        self.app("POST", &path, "application/vnd.ms-sync.wbxml", body)
    }
}

type Case = (&'static str, Request<Body>, u16);

/// Send the requests at once; every answer that is not the expected one is
/// reported, and every 503 has to say why, and when to come back.
async fn all_answer(state: &Arc<AppState>, cases: Vec<Case>) -> Vec<TestResponse> {
    let begun = Instant::now();
    let answers = join_all(cases.into_iter().map(|(name, request, wanted)| async move {
        let answer = route(request, state).await;
        (name, wanted, answer, begun.elapsed())
    }))
    .await;
    let mut wrong = Vec::new();
    for (name, wanted, answer, took) in &answers {
        let good = answer.status == *wanted
            && (*wanted != 503
                || !answer.body.is_empty() && answer.header("Retry-After").parse::<u64>().is_ok());
        let body = String::from_utf8_lossy(&answer.body);
        let line = format!(
            "{name}: {} after {} s, wanted {wanted}: {:.160}",
            answer.status,
            took.as_secs(),
            body
        );
        if std::env::var_os("BUSY_SHOW").is_some() {
            eprintln!("  {line}");
        }
        if !good {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    answers
        .into_iter()
        .map(|(_, _, answer, _)| answer)
        .collect()
}

pub(crate) fn folder_sync(key: &str) -> Element {
    Element::new("FolderHierarchy:FolderSync").with(Element::text("FolderHierarchy:SyncKey", key))
}

/// Webmail does not encrypt when it is not told which keys are in use, so it
/// must hear that they are unknown, not that there are none.
#[tokio::test(flavor = "multi_thread")]
async fn keys_of_a_busy_mailbox_are_not_missing() {
    let mailbox = Mailbox::new();
    let index = mailbox.index();
    let armored = |kind: &str| {
        json!({
            "kind": "pgp", "address": "a@b.test",
            "data": format!("-----BEGIN PGP {kind} KEY BLOCK-----"),
        })
    };
    let (public, private) = (armored("PUBLIC"), armored("PRIVATE"));
    let storage = |place: &str| mailbox.api("PUT", "/api/crypto", json!({ "storage": place }));
    let get = || mailbox.api("GET", "/api/crypto", Value::Null);
    let put = |path: &str, key: &Value| mailbox.api("PUT", path, key.clone());
    let delete = |path: &str| mailbox.api("DELETE", path, Value::Null);
    let changes = |status: u16| -> Vec<Case> {
        vec![
            ("storage", storage("browser"), status),
            ("private key", put("/api/crypto/keys/A2", &private), status),
            (
                "public key",
                put("/api/crypto/public-keys/B2", &public),
                status,
            ),
            ("no private key", delete("/api/crypto/keys/A1"), status),
            (
                "no public key",
                delete("/api/crypto/public-keys/B1"),
                status,
            ),
        ]
    };
    let state = &mailbox.state;
    for (name, request) in [
        ("storage", storage("server")),
        ("private key", put("/api/crypto/keys/A1", &private)),
        ("public key", put("/api/crypto/public-keys/B1", &public)),
    ] {
        all_answer(state, vec![(name, request, 200)]).await;
    }
    let known = |answer: &TestResponse| serde_json::from_slice::<Value>(&answer.body).unwrap();
    let before = known(&all_answer(state, vec![("keys", get(), 200)]).await[0]);
    assert_eq!(before["public_keys"][0]["used"], json!(["a@b.test"]));

    // Someone writes: the keys can be read, and nothing is changed by half.
    let held = hold_writes(&index);
    let mut cases = changes(503);
    cases.push(("keys", get(), 200));
    all_answer(state, cases).await;
    drop(held);
    let after = known(&all_answer(state, vec![("keys", get(), 200)]).await[0]);
    assert_eq!(after, before);

    // From before it was kept which ones are in use, which is written first.
    Connection::open(&index)
        .unwrap()
        .execute_batch("DROP TABLE crypto_used_keys")
        .unwrap();
    let held = hold_writes(&index);
    all_answer(state, vec![("keys, not upgraded", get(), 503)]).await;
    drop(held);
    let after = known(&all_answer(state, vec![("keys", get(), 200)]).await[0]);
    assert_eq!(after, before);

    without_log(&index);
    let held = hold_all(&index);
    let mut cases = changes(503);
    cases.push(("keys", get(), 503));
    all_answer(state, cases).await;
    drop(held);
    let after = known(&all_answer(state, vec![("keys", get(), 200)]).await[0]);
    assert_eq!(after, before);
}

/// Only what is signed counts as the message, also once the mailbox is there
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_message_in_a_busy_mailbox_is_not_missing() {
    let mailbox = Mailbox::new();
    let state = &mailbox.state;
    let message = b"From: a@b.test\r\nSubject: Signed\r\nContent-Type: multipart/signed; \
        protocol=\"application/pgp-signature\"; boundary=b\r\n\r\n\
        --b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n\
        --c\r\n\r\nSigned words\r\n\
        --c\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=a.csv\r\n\r\n1,2\r\n\
        --c--\r\n\r\n\
        --b\r\nContent-Type: application/pgp-signature\r\n\r\nx\r\n\
        --b\r\n\r\nAdded words\r\n--b--\r\n";
    let (_, uid) =
        imap_state::append_message(&state.mail_root, D, L, "INBOX", message, Vec::new()).unwrap();
    let index = mailbox.index();
    without_log(&index);
    let paths = ["", "/compose", "/attachments/1"]
        .map(|rest| format!("/api/folders/INBOX/messages/{uid}{rest}"));
    let cases = |status: u16| -> Vec<Case> {
        ["message", "reply", "attachment"]
            .into_iter()
            .zip(&paths)
            .map(|(name, path)| (name, mailbox.api("GET", path, Value::Null), status))
            .collect()
    };
    let held = hold_all(&index);
    all_answer(state, cases(503)).await;
    drop(held);
    let answers = all_answer(state, cases(200)).await;
    let detail: Value = serde_json::from_slice(&answers[0].body).unwrap();
    assert_eq!(detail["text_body"].as_str().unwrap().trim(), "Signed words");
    assert_eq!(detail["beside"]["text"], "Added words");
    assert_eq!(answers[2].body, b"1,2");
}

#[tokio::test(flavor = "multi_thread")]
async fn webmail_says_that_a_mailbox_is_busy() {
    let mailbox = Mailbox::new();
    mailbox.classify();
    let uid = mailbox.uid;
    let get = |path: &str| mailbox.api("GET", path, Value::Null);
    let message = |rest: &str| get(&format!("/api/folders/INBOX/messages/{uid}{rest}"));
    let bulk = json!({ "action": "delete", "uids": [uid] });
    let cases: Vec<Case> = vec![
        ("folders", get("/api/folders"), 503),
        ("organize", get("/api/organize"), 503),
        ("list", get("/api/folders/INBOX/messages"), 503),
        ("search", get("/api/folders/INBOX/messages?q=sailing"), 503),
        ("message", message(""), 503),
        ("raw", message("/raw"), 503),
        ("attachment", message("/attachments/0"), 503),
        ("related", message("/related"), 503),
        ("reply", message("/compose"), 503),
        ("sharing", get("/api/folders/Projects/sharing"), 503),
        (
            "events",
            get("/api/events?from=1798000000&to=1799000000"),
            503,
        ),
        ("calendars", get("/api/calendars"), 503),
        ("contacts", get("/api/addressbook"), 503),
        ("tasks", get("/api/tasks"), 503),
        ("notes", get("/api/notes"), 503),
        ("identities", get("/api/identities"), 503),
        (
            "new folder",
            mailbox.api("POST", "/api/folders", json!({ "name": "New" })),
            503,
        ),
        (
            "rename",
            mailbox.api("PATCH", "/api/folders/Projects", json!({ "name": "Work" })),
            503,
        ),
        (
            "delete folder",
            mailbox.api("DELETE", "/api/folders/Projects", Value::Null),
            503,
        ),
        (
            "delete",
            mailbox.api("POST", "/api/folders/INBOX/messages/bulk", bulk),
            503,
        ),
        (
            "read",
            mailbox.api(
                "PATCH",
                &format!("/api/folders/INBOX/messages/{uid}"),
                json!({ "seen": true }),
            ),
            503,
        ),
        (
            "accept",
            mailbox.api(
                "POST",
                &format!("/api/suggestions/{uid}/accept"),
                Value::Null,
            ),
            503,
        ),
        (
            "dismiss",
            mailbox.api(
                "POST",
                &format!("/api/suggestions/{uid}/dismiss"),
                Value::Null,
            ),
            503,
        ),
        (
            "folder idea",
            mailbox.api(
                "POST",
                "/api/organize/folders",
                json!({ "label": "Boats", "parent": "Projects" }),
            ),
            503,
        ),
        (
            "draft",
            mailbox.api(
                "POST",
                "/api/drafts",
                json!({ "to": [], "subject": "x", "text": "x" }),
            ),
            503,
        ),
    ];
    {
        let _held = hold_all(&mailbox.index());
        all_answer(&mailbox.state, cases).await;
    }
    // And that nothing is gone afterwards.
    let list = route(get("/api/folders/INBOX/messages"), &mailbox.state).await;
    let list: Value = serde_json::from_slice(&list.body).unwrap();
    assert_eq!(list["messages"][0]["subject"], "Regatta");
    let missing = route(get("/api/folders/Nowhere/messages"), &mailbox.state).await;
    assert_eq!(missing.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_classifier_does_not_hold_up_the_messages() {
    let mailbox = Mailbox::new();
    let store = mailbox.classify();
    let get = |path: &str| mailbox.api("GET", path, Value::Null);
    let message = format!("/api/folders/INBOX/messages/{}", mailbox.uid);
    let item = |answer: &TestResponse| -> Value {
        let page: Value = serde_json::from_slice(&answer.body).unwrap();
        page["messages"][0].clone()
    };
    let cases = |busy: u16| -> Vec<Case> {
        vec![
            ("list", get("/api/folders/INBOX/messages"), 200),
            ("message", get(&message), 200),
            ("organize", get("/api/organize"), busy),
            ("related", get(&format!("{message}/related")), busy),
        ]
    };
    // Someone who writes keeps nobody from reading.
    {
        let _held = hold_writes(&store);
        let begun = Instant::now();
        let answers = all_answer(&mailbox.state, cases(200)).await;
        assert!(begun.elapsed() < WAIT, "waited");
        assert_eq!(item(&answers[0])["suggestion"]["folder"], "Projects");
        assert_eq!(item(&answers[0])["labels"][0]["name"], "Boats");
    }
    // What only decorates the messages is left out when it cannot be read.
    without_log(&store);
    {
        let _held = hold_all(&store);
        let begun = Instant::now();
        let list = route(get("/api/folders/INBOX/messages"), &mailbox.state).await;
        assert_eq!(list.status, 200);
        assert!(begun.elapsed() < WAIT, "waited {:?}", begun.elapsed());
        assert_eq!(item(&list)["subject"], "Regatta");
        assert_eq!(item(&list)["suggestion"], Value::Null);
        assert_eq!(item(&list)["labels"], Value::Null);
        all_answer(&mailbox.state, cases(503)).await;
    }
    let list = route(get("/api/folders/INBOX/messages"), &mailbox.state).await;
    assert_eq!(item(&list)["labels"][0]["name"], "Boats");
}

#[tokio::test(flavor = "multi_thread")]
async fn jmap_apps_are_told_to_try_again() {
    let mailbox = Mailbox::new();
    let get = |path: &str| mailbox.app("GET", path, "application/json", Vec::new());
    let answer = |answer: &TestResponse| -> Vec<Value> {
        assert_eq!(
            answer.status,
            200,
            "{}",
            String::from_utf8_lossy(&answer.body)
        );
        let body: Value = serde_json::from_slice(&answer.body).unwrap();
        body["methodResponses"].as_array().unwrap().clone()
    };
    let calls = json!([
        ["Mailbox/get", {}, "0"],
        ["Email/query", {}, "1"],
        ["CalendarEvent/get", {}, "2"],
        ["ContactCard/get", {}, "3"],
    ]);
    let before = answer(&route(mailbox.jmap(calls.clone()), &mailbox.state).await);
    let account = before[0][1]["accountId"].as_str().unwrap().to_string();
    let state = before[0][1]["state"].clone();
    let email = before[1][1]["ids"][0].as_str().unwrap().to_string();
    let changes = json!([["Mailbox/changes", { "sinceState": state }, "0"]]);
    let blob = format!("/jmap/download/{account}/{email}/a.eml");
    let set = json!([["Mailbox/set", { "create": { "a": { "name": "New" } } }, "0"]]);
    {
        let _held = hold_all(&mailbox.index());
        let begun = Instant::now();
        let cases: Vec<Case> = vec![
            ("get", mailbox.jmap(calls), 200),
            ("changes", mailbox.jmap(changes), 200),
            ("set", mailbox.jmap(set), 200),
            ("session", get("/jmap/session"), 503),
            (
                "events",
                get("/jmap/eventsource/?types=*&closeafter=no&ping=0"),
                503,
            ),
            ("blob", get(&blob), 503),
        ];
        let answers = all_answer(&mailbox.state, cases).await;
        // One wait for the account, whatever the number of calls.
        assert!(begun.elapsed() < 2 * WAIT, "waited {:?}", begun.elapsed());
        for refused in answers[..3].iter().flat_map(answer) {
            assert_eq!(refused[0], "error", "{refused}");
            assert_eq!(refused[1]["type"], "serverUnavailable", "{refused}");
        }
    }
    assert_eq!(route(get(&blob), &mailbox.state).await.status, 200);
}

/// The submission service at `address`, which refuses what it gets at `stage`
/// with `reply` for as long as `busy` is set.
async fn sometimes_busy(
    address: std::net::SocketAddr,
    stage: &'static str,
    reply: &'static str,
    busy: Arc<AtomicBool>,
) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let mut service = tokio::net::TcpStream::connect(address).await.unwrap();
            if !busy.load(Ordering::SeqCst) {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut service).await;
                continue;
            }
            let greeting = match stage {
                "" => reply,
                _ => "220 test",
            };
            let (read, mut write) = client.split();
            write
                .write_all(format!("{greeting}\r\n").as_bytes())
                .await
                .unwrap();
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let answer = match line.split(' ').next().unwrap() {
                    word if word == stage => reply,
                    "DATA" => "354 go",
                    "AUTH" => "235 ok",
                    "EHLO" | "MAIL" | "RCPT" | "RSET" => "250 ok",
                    _ => continue,
                };
                if write
                    .write_all(format!("{answer}\r\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    own
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_submission_service_sends_nothing_and_says_so() {
    for (stage, reply) in [
        ("", "421 4.3.2 Too many concurrent sessions"),
        ("AUTH", rmail_common::local_submit::BUSY_ACCOUNTS),
        ("RCPT", "451 4.3.0 Recipient database unavailable"),
        (".", "451 4.3.0 Temporary delivery failure"),
    ] {
        let mut mailbox = Mailbox::new();
        let root = mailbox.state.mail_root.clone();
        let (address, mut received) = crate::jmap::tests::fake_submission(root).await;
        let busy = Arc::new(AtomicBool::new(true));
        let address = sometimes_busy(address, stage, reply, busy.clone()).await;
        Arc::get_mut(&mut mailbox.state).unwrap().submission = Some(address);
        let state = &mailbox.state;
        let answer = |answer: &TestResponse| -> Value {
            let body: Value = serde_json::from_slice(&answer.body).unwrap();
            body["methodResponses"].clone()
        };
        let jmap = |calls: Value| {
            let body = json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
                    "urn:ietf:params:jmap:submission"],
                "methodCalls": calls,
            });
            let body = body.to_string().into_bytes();
            mailbox.app("POST", "/jmap/api/", "application/json", body)
        };
        let draft = b"From: user@example.test\r\nTo: a@b.test\r\nSubject: jmap\r\n\r\nHi\r\n";
        let drafts = ["Drafts".to_string()];
        let email =
            imap_state::append_email(&state.mail_root, D, L, &drafts, draft, &[], None).unwrap();
        let identities = answer(&route(jmap(json!([["Identity/get", {}, "0"]])), state).await);
        let submit = json!([["EmailSubmission/set", {"create": {"s": {
            "identityId": identities[0][1]["list"][0]["id"], "emailId": email,
        }}}, "0"]]);
        let web = json!({"to": ["a@b.test"], "subject": "web", "text": "Hi"});
        let phone = Element::new("ComposeMail:SendMail")
            .with(Element::text("ComposeMail:ClientId", "1"))
            .with(Element::new("ComposeMail:SaveInSentItems"))
            .with(Element {
                opaque: Some(b"To: a@b.test\r\nSubject: phone\r\n\r\nHi\r\n".to_vec()),
                ..Element::new("ComposeMail:MIME")
            });
        for wanted in [503, 200] {
            busy.store(wanted == 503, Ordering::SeqCst);
            let cases: Vec<Case> = vec![
                (
                    "webmail",
                    mailbox.api("POST", "/api/send", web.clone()),
                    wanted,
                ),
                ("phone", mailbox.phone("SendMail", &phone), wanted),
                ("app", jmap(submit.clone()), 200),
            ];
            let answers = all_answer(state, cases).await;
            let app = answer(&answers[2]);
            if wanted == 503 {
                let refused = &app[0][1]["notCreated"]["s"];
                assert_eq!(refused["type"], "serverUnavailable", "{stage}: {app}");
                let webmail = String::from_utf8_lossy(&answers[0].body);
                assert_eq!(webmail, crate::busy::MESSAGE);
                assert!(received.try_recv().is_err(), "{stage}: sent");
            } else {
                assert!(app[0][1]["created"]["s"]["id"].is_string(), "{app}");
            }
        }
        let mut sent = Vec::new();
        for _ in 0..3 {
            let (_, data) = received.recv().await.unwrap();
            let subject = data.lines().find_map(|line| line.strip_prefix("Subject: "));
            sent.push(subject.unwrap().to_string());
        }
        sent.sort();
        assert_eq!(sent, ["jmap", "phone", "web"], "{stage}");
        assert!(received.try_recv().is_err(), "{stage}: sent again");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_note_that_was_saved_is_not_reported_as_unsaved() {
    let mailbox = Mailbox::new();
    let root = mailbox.state.mail_root.clone();
    let index = mailbox.index();
    // Saved on a thread of its own, where the hook is.
    let save = move |id: Option<String>, text: &'static str| {
        let (root, index) = (root.clone(), index.clone());
        std::thread::spawn(move || {
            let held = Arc::new(std::sync::Mutex::new(None));
            let holder = held.clone();
            hooks::on_step(Some(Box::new(move |step| {
                if step == "noted" {
                    *holder.lock().unwrap() = Some(hold_writes(&index));
                }
            })));
            let saved = match &id {
                Some(id) => {
                    crate::notes::edit(&root, USER, D, L, id, text).map(|note| note.unwrap())
                }
                None => crate::notes::create(&root, USER, D, L, None, text),
            };
            assert!(held.lock().unwrap().take().is_some());
            hooks::on_step(None);
            let listed = crate::notes::list(&root, D, L).unwrap();
            (saved.unwrap(), listed)
        })
        .join()
        .unwrap()
    };
    let (first, listed) = save(None, "Milk\nand eggs");
    assert_eq!(listed, std::slice::from_ref(&first));
    let (second, listed) = save(Some(first.id.clone()), "Milk\nand bread");
    assert_eq!(second.id, first.id);
    assert_eq!(listed, [second], "the old version went with it");
}

#[tokio::test(flavor = "multi_thread")]
async fn calendars_and_contacts_are_not_gone_while_they_are_busy() {
    let mailbox = Mailbox::new();
    let dav = |method: &str, path: &str, body: &str| {
        mailbox.app(method, path, "application/xml", body.into())
    };
    let home = format!("/dav/calendars/{USER}/");
    let books = format!("/dav/addressbooks/{USER}/");
    let query = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"/></c:filter></c:calendar-query>"#;
    let changed = r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token/><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>"#;
    let calendar = format!("{home}default/");
    let event = format!("{calendar}e1.ics");
    let cases = |busy: bool| -> Vec<Case> {
        let or = |code: u16| if busy { 503 } else { code };
        vec![
            ("root", dav("PROPFIND", "/dav/", ""), or(207)),
            ("home", dav("PROPFIND", &home, ""), or(207)),
            ("books", dav("PROPFIND", &books, ""), or(207)),
            ("calendar", dav("PROPFIND", &calendar, ""), or(207)),
            ("query", dav("REPORT", &calendar, query), or(207)),
            ("sync", dav("REPORT", &calendar, changed), or(207)),
            ("event", dav("GET", &event, ""), or(200)),
        ]
    };
    {
        let _held = hold_all(&mailbox.index());
        let mut cases = cases(true);
        cases.push(("delete", dav("DELETE", &event, ""), 503));
        cases.push(("put", dav("PUT", &event, "BEGIN:VCALENDAR"), 503));
        cases.push(("create", dav("MKCALENDAR", &format!("{home}new/"), ""), 503));
        all_answer(&mailbox.state, cases).await;
    }
    all_answer(&mailbox.state, cases(false)).await;
}

pub(crate) fn collection_sync(id: &str, key: &str, commands: Option<Element>) -> Element {
    let mut collection = Element::new("AirSync:Collection")
        .with(Element::text("AirSync:SyncKey", key))
        .with(Element::text("AirSync:CollectionId", id));
    if key != "0" {
        collection.push(Element::new("AirSync:GetChanges"));
    }
    collection.children.extend(commands);
    Element::new("AirSync:Sync").with(Element::new("AirSync:Collections").with(collection))
}

#[tokio::test(flavor = "multi_thread")]
async fn phones_keep_what_they_have_of_a_busy_mailbox() {
    let mailbox = Mailbox::new();
    let state = &mailbox.state;
    let send = async |command: &str, body: &Element| {
        let answer = route(mailbox.phone(command, body), state).await;
        assert_eq!(answer.status, 200, "{command}");
        wbxml::decode(&answer.body).unwrap()
    };
    let folders = send("FolderSync", &folder_sync("0")).await;
    let id = |name: &str| -> String {
        let changes = folders.child("FolderHierarchy:Changes").unwrap();
        changes
            .children_named("FolderHierarchy:Add")
            .find(|add| add.value("FolderHierarchy:DisplayName").as_deref() == Some(name))
            .and_then(|add| add.value("FolderHierarchy:ServerId"))
            .unwrap()
    };
    let (inbox, projects, calendar) = (id("Inbox"), id("Projects"), id("Calendar"));
    for folder in [&inbox, &calendar] {
        send("Sync", &collection_sync(folder, "0", None)).await;
        send("Sync", &collection_sync(folder, "1", None)).await;
    }
    let message = format!("{inbox}:{}", mailbox.uid);
    let ping = Element::new("Ping:Ping")
        .with(Element::text("Ping:HeartbeatInterval", "60"))
        .with(
            Element::new("Ping:Folders").with(
                Element::new("Ping:Folder")
                    .with(Element::text("Ping:Id", inbox.clone()))
                    .with(Element::text("Ping:Class", "Email")),
            ),
        );
    let mv = Element::new("Move:MoveItems").with(
        Element::new("Move:Move")
            .with(Element::text("Move:SrcMsgId", message.clone()))
            .with(Element::text("Move:SrcFldId", inbox.clone()))
            .with(Element::text("Move:DstFldId", projects.clone())),
    );
    let fetch = Element::new("ItemOperations:ItemOperations").with(
        Element::new("ItemOperations:Fetch")
            .with(Element::text("AirSync:CollectionId", inbox.clone()))
            .with(Element::text("AirSync:ServerId", message.clone())),
    );
    let new = Element::new("FolderHierarchy:FolderCreate")
        .with(Element::text("FolderHierarchy:SyncKey", "1"))
        .with(Element::text("FolderHierarchy:ParentId", "0"))
        .with(Element::text("FolderHierarchy:DisplayName", "New"));
    {
        let _held = hold_all(&mailbox.index());
        let cases: Vec<Case> = vec![
            (
                "folders",
                mailbox.phone("FolderSync", &folder_sync("1")),
                503,
            ),
            (
                "mail",
                mailbox.phone("Sync", &collection_sync(&inbox, "2", None)),
                503,
            ),
            (
                "calendar",
                mailbox.phone("Sync", &collection_sync(&calendar, "2", None)),
                503,
            ),
            ("fetch", mailbox.phone("ItemOperations", &fetch), 503),
            ("new folder", mailbox.phone("FolderCreate", &new), 503),
            ("move", mailbox.phone("MoveItems", &mv), 200),
        ];
        let answers = all_answer(state, cases).await;
        let moved = wbxml::decode(&answers[5].body).unwrap();
        // Locked: try again (MS-ASCMD 2.2.3.177.10).
        let status = moved.child("Move:Response").unwrap().value("Move:Status");
        assert_eq!(status.as_deref(), Some("7"));
        // Not "the folders have changed", which has the phone fetch them.
        let mut waiting = std::pin::pin!(route(mailbox.phone("Ping", &ping), state));
        let ended = tokio::time::timeout(3 * WAIT, &mut waiting).await;
        if let Ok(ended) = ended {
            panic!("{} {:?}", ended.status, wbxml::decode(&ended.body));
        }
    }
    // Nothing is deleted from the phone afterwards.
    let folders = send("FolderSync", &folder_sync("1")).await;
    let changes = folders.child("FolderHierarchy:Changes").unwrap();
    assert_eq!(changes.value("FolderHierarchy:Count").as_deref(), Some("0"));
    let synced = send("Sync", &collection_sync(&inbox, "2", None)).await;
    let synced = synced.child("AirSync:Collections").unwrap();
    let synced = synced.child("AirSync:Collection").unwrap();
    assert_eq!(synced.value("AirSync:Status").as_deref(), Some("1"));
    assert!(synced.child("AirSync:Commands").is_none(), "{synced:?}");
    // The phone's own state is another database.
    let devices = mailbox.index().with_file_name("rmail-eas.sqlite");
    let _held = hold_writes(&devices);
    let cases: Vec<Case> = vec![
        (
            "folders",
            mailbox.phone("FolderSync", &folder_sync("2")),
            503,
        ),
        ("ping", mailbox.phone("Ping", &ping), 503),
    ];
    all_answer(state, cases).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_are_listed_only_with_their_properties() {
    let mailbox = Mailbox::new();
    let dav = |method: &str, path: &str, body: &str| {
        mailbox.app(method, path, "application/xml", body.into())
    };
    let set = r#"<d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><t:color xmlns:t="urn:t">blue</t:color></d:prop></d:set></d:propertyupdate>"#;
    let cases: Vec<Case> = vec![("upload", dav("PUT", "/webdav/a.txt", "a"), 201)];
    all_answer(&mailbox.state, cases).await;
    let cases: Vec<Case> = vec![("set", dav("PROPPATCH", "/webdav/a.txt", set), 207)];
    all_answer(&mailbox.state, cases).await;
    let store = mailbox.index().with_file_name("rmail-drive-props.sqlite");
    {
        let _held = hold_writes(&store);
        let cases: Vec<Case> = vec![
            ("list", dav("PROPFIND", "/webdav/", ""), 207),
            ("set", dav("PROPPATCH", "/webdav/a.txt", set), 503),
        ];
        let answers = all_answer(&mailbox.state, cases).await;
        assert!(String::from_utf8_lossy(&answers[0].body).contains("blue"));
    }
    let _held = hold_all(&store);
    let cases: Vec<Case> = vec![
        ("list", dav("PROPFIND", "/webdav/", ""), 503),
        ("read", dav("GET", "/webdav/a.txt", ""), 200),
    ];
    all_answer(&mailbox.state, cases).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_account_database_signs_nobody_out() {
    let mailbox = Mailbox::new();
    let state = &mailbox.state;
    let (_, password) =
        rmail_common::two_factor::create_app_password(&state.db_path, USER, "Phone").unwrap();
    // A connection from before the tables for it were made would make them once
    // more, and only then see that they are there.
    let connections: Vec<_> = (0..8)
        .map(|_| rmail_common::sqlite_pool::connection(&state.db_path).unwrap())
        .collect();
    for connection in &connections {
        connection
            .query_row("SELECT COUNT(*) FROM app_passwords", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
    }
    drop(connections);
    let wbxml = "application/vnd.ms-sync.wbxml";
    let device = |command: &str| {
        format!(
            "{}?Cmd={command}&User={USER}&DeviceId=Dev1&DeviceType=iPhone",
            crate::eas::PATH
        )
    };
    let hierarchy = wbxml::encode(&folder_sync("0"));
    let calendars = format!("/dav/calendars/{USER}/");
    let login = json!({ "address": USER, "password": "secret" });
    // An app password is noted as used, which a reader can do without.
    {
        let _held = hold_writes(&state.db_path);
        let app = |method: &str, path: &str, kind: &str, body: Vec<u8>| {
            mailbox.app_as(&password, method, path, kind, body)
        };
        let cases: Vec<Case> = vec![
            (
                "calendars",
                app("PROPFIND", &calendars, "text/xml", Vec::new()),
                207,
            ),
            (
                "phone",
                app("POST", &device("FolderSync"), wbxml, hierarchy.clone()),
                200,
            ),
            (
                "session",
                mailbox.api("GET", "/api/session", Value::Null),
                200,
            ),
        ];
        all_answer(state, cases).await;
    }
    without_log(&state.db_path);
    let held = hold_all(&state.db_path);
    // More tries than wrong passwords are allowed.
    for _ in 0..3 {
        let get = |path: &str| mailbox.api("GET", path, Value::Null);
        let app = |password: &str, method: &str, path: &str, kind: &str, body: Vec<u8>| {
            mailbox.app_as(password, method, path, kind, body)
        };
        let mut cases: Vec<Case> = vec![
            ("session", get("/api/session"), 503),
            ("folders", get("/api/folders"), 503),
            (
                "sign-in",
                mailbox.api("POST", "/api/login", login.clone()),
                503,
            ),
        ];
        for password in ["secret", &password] {
            cases.push((
                "jmap",
                app(password, "GET", "/jmap/session", "text/plain", Vec::new()),
                503,
            ));
            cases.push((
                "calendars",
                app(password, "PROPFIND", &calendars, "text/xml", Vec::new()),
                503,
            ));
            cases.push((
                "files",
                app(password, "PROPFIND", "/webdav/", "text/xml", Vec::new()),
                503,
            ));
            cases.push((
                "phone",
                app(
                    password,
                    "POST",
                    &device("FolderSync"),
                    wbxml,
                    hierarchy.clone(),
                ),
                503,
            ));
        }
        all_answer(state, cases).await;
    }
    drop(held);
    let cases: Vec<Case> = vec![
        ("sign-in", mailbox.api("POST", "/api/login", login), 200),
        (
            "calendars",
            mailbox.app("PROPFIND", &calendars, "text/xml", Vec::new()),
            207,
        ),
    ];
    all_answer(state, cases).await;
}

/// A recovery code passes only once, so it is not spent on a sign-in that
/// fails for another reason.
#[tokio::test]
async fn a_sign_in_that_fails_spends_no_recovery_code() {
    use rmail_common::two_factor;
    let td = tempfile::tempdir().unwrap();
    let state = state(&td);
    let secret = two_factor::begin(&state.db_path, USER).unwrap();
    let step = chrono::Utc::now().timestamp() / two_factor::STEP_SECONDS;
    let code = two_factor::code_at(&two_factor::base32_decode(&secret).unwrap(), step);
    let codes = two_factor::confirm(&state.db_path, USER, &format!("{code:06}")).unwrap();
    let login = json!({"address": USER, "password": "secret", "code": codes.unwrap()[0]});
    let login = login.to_string();
    let status = async || {
        let request = req("POST", "/api/login", login.as_bytes(), None);
        route(request, &state).await.status
    };
    // The database is busy from when the answer is put together.
    without_log(&state.db_path);
    let held: Arc<std::sync::Mutex<Option<Held>>> = Arc::default();
    let (path, taken) = (state.db_path.clone(), held.clone());
    hooks::on_step(Some(Box::new(move |step| {
        if step == "session" {
            taken.lock().unwrap().get_or_insert_with(|| hold_all(&path));
        }
    })));
    assert_eq!(status().await, 503);
    hooks::on_step(None);
    assert!(held.lock().unwrap().take().is_some());
    assert_eq!(status().await, 200);
    assert_eq!(status().await, 401, "it passes once");
}
