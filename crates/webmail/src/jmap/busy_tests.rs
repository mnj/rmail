//! A database that becomes busy in the middle of a call that changes
//! something. Each call is made once for each of its steps, with the database
//! locked from there on, and what it answers is then followed as an app does:
//! whatever is `serverUnavailable` is sent again. In the end everything has to
//! be there once, and every message sent once.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rmail_common::{acl, hold, imap_state};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

use super::tests::{FRIEND, USER, fake_submission, state};
use super::{Ctx, account_id, accounts, process, user_for};
use crate::api::AppState;
use crate::busy::hooks;

const D: &str = "example.test";

#[derive(Debug, Clone, Copy, PartialEq)]
enum Lock {
    /// Nobody else can write to the mailbox.
    Mailbox,
    /// Nor read it.
    Unreadable,
    /// The mailbox, for a little longer than one wait.
    Passing,
    /// The database of the accounts.
    Accounts,
}

fn lock(path: &std::path::Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection.busy_timeout(Duration::from_secs(60)).unwrap();
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    connection
}

/// Run a request, with a database locked from its `at`th step on. Returns the
/// responses and the name of that step, if the request got there.
fn run(
    state: &Arc<AppState>,
    calls: &Value,
    created: &Map<String, Value>,
    at: Option<(Lock, usize)>,
) -> (Vec<Value>, Option<&'static str>, usize) {
    let user = user_for(USER).unwrap();
    let accounts = accounts(state, &user).unwrap();
    let mut ctx = Ctx::new(state.clone(), user, accounts);
    let steps = Rc::new(Cell::new(0));
    let taken = Rc::new(Cell::new(None));
    let held: Rc<RefCell<Vec<Connection>>> = Rc::default();
    let passing: Rc<RefCell<Option<JoinHandle<()>>>> = Rc::default();
    let hook = {
        let (steps, taken, state) = (steps.clone(), taken.clone(), state.clone());
        let (held, passing) = (held.clone(), passing.clone());
        move |name| {
            let step = steps.replace(steps.get() + 1);
            let Some((kind, _)) = at.filter(|(_, at)| *at == step) else {
                return;
            };
            taken.set(Some(name));
            let index = |local| imap_state::state_db_path(&state.mail_root, D, local);
            match kind {
                Lock::Accounts => held.borrow_mut().push(lock(&state.db_path)),
                Lock::Passing => {
                    let connection = lock(&index("user"));
                    *passing.borrow_mut() = Some(std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_secs(7));
                        drop(connection);
                    }));
                }
                Lock::Mailbox | Lock::Unreadable => {
                    hooks::set_unreadable(kind == Lock::Unreadable);
                    let locks = ["user", "friend"].map(|local| lock(&index(local)));
                    held.borrow_mut().extend(locks);
                }
            }
        }
    };
    hooks::on_step(Some(Box::new(hook)));
    let request = json!({
        "using": [super::CORE, super::MAIL, super::SUBMISSION, super::VACATION,
            super::CONTACTS, super::CALENDARS],
        "methodCalls": calls,
        "createdIds": created,
    });
    let answer = process(&mut ctx, &request).unwrap();
    hooks::on_step(None);
    hooks::set_unreadable(false);
    held.borrow_mut().clear();
    if let Some(passing) = passing.take() {
        passing.join().unwrap();
    }
    let responses = answer["methodResponses"].as_array().unwrap().clone();
    (responses, taken.get(), steps.get())
}

fn ask(state: &Arc<AppState>, name: &str, args: Value) -> Value {
    let (mut responses, ..) = run(state, &json!([[name, args, "0"]]), &Map::new(), None);
    let answer = responses.remove(0);
    assert_eq!(answer[0], name, "{answer}");
    answer[1].clone()
}

fn mailbox_id(state: &AppState, local: &str, name: &str) -> String {
    let folder = imap_state::find_folder(&state.mail_root, D, local, name).unwrap();
    folder.unwrap().mailbox_id
}

/// Everything the user and their friend have, but for ids and times.
fn world(state: &Arc<AppState>) -> Vec<String> {
    let mut all = Vec::new();
    for local in ["user", "friend"] {
        for folder in imap_state::list_folders(&state.mail_root, D, local).unwrap() {
            let owner = format!("{local}@{D}");
            let grants = acl::entries(&state.db_path, &owner, &folder.mailbox_id).unwrap();
            all.push(format!(
                "{local}/{} {} {}",
                folder.name,
                folder.subscribed,
                grants.len()
            ));
            let (_, messages) =
                imap_state::load_folder(&state.mail_root, D, local, &folder.name).unwrap();
            for message in messages {
                let data = std::fs::read_to_string(&message.path).unwrap();
                let subject = data.lines().find(|line| line.starts_with("Subject: "));
                let mut flags = message.flags;
                flags.sort();
                all.push(format!(
                    "{local}/{}: {} {flags:?}",
                    folder.name,
                    subject.unwrap_or_default()
                ));
            }
        }
    }
    // One that was sent may be missing: there was no way to note it.
    let submissions = ask(state, "EmailSubmission/get", json!({}));
    let submissions = submissions["list"].as_array().unwrap();
    for submission in submissions {
        if submission["undoStatus"] != "final" {
            all.push(format!("submission {}", submission["undoStatus"]));
        }
    }
    for (kind, keys) in [
        ("Identity", &["name", "email"][..]),
        ("AddressBook", &["name"]),
        ("ContactCard", &["name", "uid"]),
        ("Calendar", &["name"]),
        ("CalendarEvent", &["title", "uid"]),
        ("VacationResponse", &["isEnabled", "subject"]),
    ] {
        for item in ask(state, &format!("{kind}/get"), json!({}))["list"]
            .as_array()
            .unwrap()
        {
            let shown = keys
                .iter()
                .map(|key| match &item[*key]["full"] {
                    Value::Null => item[*key].to_string(),
                    full => full.to_string(),
                })
                .collect::<Vec<_>>();
            all.push(format!("{kind} {shown:?}"));
        }
    }
    all.sort();
    all
}

/// The part of a call an app sends again: what the answer calls unavailable.
/// Nothing else may be missing from it.
fn again(call: &Value, answer: &Value) -> Option<Value> {
    if answer[0] == "error" {
        assert_eq!(answer[1]["type"], "serverUnavailable", "{answer}");
        return Some(call.clone());
    }
    let mut args = call[1].as_object().unwrap().clone();
    let mut left = 0;
    let missing = |key: &str| -> Map<String, Value> {
        let missing = answer[1][key].as_object().cloned().unwrap_or_default();
        for error in missing.values() {
            assert_eq!(error["type"], "serverUnavailable", "{answer}");
        }
        missing
    };
    for (key, not, done) in [
        ("create", "notCreated", "created"),
        ("emails", "notCreated", "created"),
        ("update", "notUpdated", "updated"),
    ] {
        if let Some(objects) = args.get_mut(key).and_then(Value::as_object_mut) {
            let missing = missing(not);
            for id in objects.keys() {
                let done = answer[1][done].get(id).is_some();
                assert_ne!(done, missing.contains_key(id), "{key} {id}: {answer}");
            }
            objects.retain(|id, _| missing.contains_key(id));
            left += objects.len();
        }
    }
    if let Some(ids) = args.get_mut("destroy").and_then(Value::as_array_mut) {
        let missing = missing("notDestroyed");
        let gone = answer[1]["destroyed"].as_array().cloned();
        let gone = gone.unwrap_or_default();
        for id in ids.iter() {
            let missing = missing.contains_key(id.as_str().unwrap());
            assert_ne!(gone.contains(id), missing, "destroy {id}: {answer}");
        }
        ids.retain(|id| missing.contains_key(id.as_str().unwrap()));
        left += ids.len();
    }
    (left > 0).then(|| json!([call[0], args, call[2]]))
}

/// An app that goes on from the state in the answer hears of everything done,
/// unless it was told all about it.
fn changes_are_heard_of(state: &Arc<AppState>, answer: &Value) {
    let Some((kind, _)) = answer[0].as_str().unwrap().split_once('/') else {
        return;
    };
    // Kept without a change log of their own.
    if matches!(kind, "VacationResponse" | "EmailSubmission") {
        return;
    }
    let (since, account) = (&answer[1]["newState"], &answer[1]["accountId"]);
    let name = format!("{kind}/changes");
    let args = json!({"accountId": account, "sinceState": since});
    let (changes, ..) = run(state, &json!([[name, args, "0"]]), &Map::new(), None);
    // The rights on shared mailboxes changed: everything is fetched again.
    if *account == account_id(FRIEND) && changes[0][1]["type"] == "cannotCalculateChanges" {
        return;
    }
    assert_eq!(changes[0][0], name, "{changes:?}");
    let changes = &changes[0][1];
    let told = |key: &str, id: &Value| {
        let ids = ["created", "updated", "destroyed"].map(|list| changes[list].as_array().unwrap());
        // Up to date already: then the answer has all there is to know.
        let known = *since != answer[1]["oldState"]
            && (kind != "Email"
                || key != "created"
                || answer[1]["created"]
                    .as_object()
                    .unwrap()
                    .values()
                    .all(|created| created["threadId"].is_string()));
        assert!(
            known || ids.iter().any(|ids| ids.contains(id)),
            "{key} {id} is hidden by {since}: {answer} {changes}"
        );
    };
    for created in answer[1]["created"].as_object().into_iter().flatten() {
        told("created", &created.1["id"]);
    }
    for updated in answer[1]["updated"].as_object().into_iter().flatten() {
        told("updated", &json!(updated.0));
    }
    for destroyed in answer[1]["destroyed"].as_array().into_iter().flatten() {
        told("destroyed", destroyed);
    }
}

/// What is to be done: calls, and one that does what the first one implies.
type Plan = (Value, Option<Value>);
/// Prepares the accounts and says what to do.
type Prepare = fn(&Arc<AppState>) -> Plan;

/// Run the plan, with a lock at one step, and then what an app sends after
/// it. Returns the world, how often a message was sent, and the steps.
fn follow(
    prepare: Prepare,
    submission: std::net::SocketAddr,
    dir: tempfile::TempDir,
    at: Option<(Lock, usize)>,
) -> (Vec<String>, Option<&'static str>, usize, Vec<Value>) {
    let state = state(&dir, Some(submission));
    let (calls, implied) = prepare(&state);
    // As they are made on first use.
    world(&state);
    let (answers, taken, steps) = run(&state, &calls, &Map::new(), at);
    let calls = calls.as_array().unwrap();
    let mut left = Vec::new();
    for call in calls {
        let mut own = answers.iter().filter(|answer| answer[2] == call[2]);
        let answer = own.next().unwrap();
        if answer[0] != "error" {
            assert_eq!(answer[0], call[0], "{answers:?}");
            changes_are_heard_of(&state, answer);
        }
        let more = again(call, answer);
        // Its own error, for what the call implies.
        if let Some(implicit) = own.next() {
            let implied = json!([
                implied.as_ref().unwrap()[0],
                implied.as_ref().unwrap()[1],
                "i"
            ]);
            assert!(more.is_none(), "{answers:?}");
            left.extend(again(&implied, implicit));
        }
        left.extend(more);
    }
    if at.is_none() {
        assert!(left.is_empty(), "{answers:?}");
    } else if !left.is_empty() {
        // What it knows of the objects it named in the first request.
        let created = answers
            .iter()
            .filter_map(|answer| answer[1]["created"].as_object())
            .flatten()
            .map(|(key, object)| (key.clone(), object["id"].clone()))
            .collect();
        let (answers, ..) = run(&state, &json!(left), &created, None);
        for (call, answer) in left.iter().zip(&answers) {
            assert!(again(call, answer).is_none(), "{answers:?}");
        }
    }
    let mut world = world(&state);
    let held = hold::waiting_for(&state.mail_root, USER).unwrap();
    world.push(format!("{} held", held.len()));
    (world, taken, steps, answers)
}

/// So many at a time: each has databases and threads of its own.
static TURNS: Semaphore = Semaphore::const_new(40);

/// Returns what is there after an undisturbed run.
async fn everything_is_done_once(prepare: Prepare, locks: &[Lock]) -> Vec<String> {
    let one = |at: Option<(Lock, usize)>| async move {
        let _turn = TURNS.acquire().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mail_root = dir.path().join("mail");
        std::fs::create_dir_all(&mail_root).unwrap();
        let (address, mut received) = fake_submission(mail_root).await;
        let done = tokio::task::spawn_blocking(move || follow(prepare, address, dir, at)).await;
        // It takes one connection after the other: greeted, it has reported
        // all messages before.
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.read_u8().await.unwrap();
        let mut count = 0;
        while received.try_recv().is_ok() {
            count += 1;
        }
        (at, done, count)
    };
    let (_, first, messages) = one(None).await;
    let (wanted, _, steps, answers) = first.unwrap();
    if std::env::var_os("BUSY_SHOW").is_some() {
        eprintln!("{steps} steps, {messages} sent, {wanted:#?} {answers:#?}");
        return wanted;
    }
    assert!(steps > 3);
    let runs = locks
        .iter()
        .flat_map(|lock| (0..steps).map(|step| one(Some((*lock, step)))));
    let mut wrong = Vec::new();
    for (at, done, count) in futures_util::future::join_all(runs).await {
        let Ok((world, taken, _, answers)) = done else {
            wrong.push(format!("{at:?}: see above"));
            continue;
        };
        assert!(taken.is_some(), "{at:?} was not reached");
        if world != wanted || count != messages {
            let all: BTreeSet<_> = world.iter().chain(&wanted).collect();
            let times = |list: &[String], item: &String| list.iter().filter(|i| *i == item).count();
            let differ: Vec<_> = all
                .into_iter()
                .filter(|item| times(&world, item) != times(&wanted, item))
                .map(|item| format!("{}x {item}", times(&world, item)))
                .collect();
            wrong.push(format!(
                "{at:?} ({}): sent {count} of {messages}, {differ:?} {answers:?}",
                taken.unwrap()
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    wanted
}

/// Store a message; returns its email id.
fn stored(state: &Arc<AppState>, local: &str, folder: &str, subject: &str) -> String {
    let message = format!(
        "From: {USER}\r\nTo: to@x.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@{D}>\r\n\r\nHi\r\n"
    );
    let flags = vec!["\\Draft".to_string()];
    let folders = [folder.to_string()];
    imap_state::append_email(
        &state.mail_root,
        D,
        local,
        &folders,
        message.as_bytes(),
        &flags,
        None,
    )
    .unwrap()
}

fn submission(state: &Arc<AppState>, envelope: Value) -> Plan {
    let draft = stored(state, "user", "Drafts", "Hello");
    let identities = ask(state, "Identity/get", json!({}));
    let identity = &identities["list"][0]["id"];
    let filed = json!({
        format!("mailboxIds/{}", mailbox_id(state, "user", "Drafts")): null,
        format!("mailboxIds/{}", mailbox_id(state, "user", "Sent")): true,
        "keywords/$draft": null,
    });
    let calls = json!([["EmailSubmission/set", {
        "create": {"send": {"identityId": identity, "emailId": draft, "envelope": envelope}},
        "onSuccessUpdateEmail": {"#send": filed.clone()},
    }, "0"]]);
    let implied = json!(["Email/set", {"update": {draft: filed}}]);
    (calls, Some(implied))
}

fn submission_now(state: &Arc<AppState>) -> Plan {
    submission(state, Value::Null)
}

fn submission_later(state: &Arc<AppState>) -> Plan {
    submission(
        state,
        json!({
            "mailFrom": {"email": USER, "parameters": {"HOLDFOR": "3600"}},
            "rcptTo": [{"email": "to@x.test"}],
        }),
    )
}

fn submission_cancelled(state: &Arc<AppState>) -> Plan {
    let (calls, _) = submission_later(state);
    let mut create = calls[0][1].clone();
    let mut ids = Vec::new();
    create["onSuccessUpdateEmail"] = Value::Null;
    for _ in 0..2 {
        let sent = ask(state, "EmailSubmission/set", create.clone());
        ids.push(sent["created"]["send"]["id"].as_str().unwrap().to_string());
    }
    let calls = json!([["EmailSubmission/set", {
        "update": {ids[0].clone(): {"undoStatus": "canceled"}},
        "destroy": [ids[1]],
    }, "0"]]);
    (calls, None)
}

fn draft(subject: &str, mailboxes: &[String]) -> Value {
    let mailboxes: Map<String, Value> = mailboxes
        .iter()
        .map(|id| (id.clone(), json!(true)))
        .collect();
    json!({
        "mailboxIds": mailboxes,
        "keywords": {"$draft": true},
        "from": [{"email": USER}],
        "to": [{"email": "to@x.test"}],
        "subject": subject,
        "bodyValues": {"b": {"value": "Hi there"}},
        "textBody": [{"partId": "b"}],
    })
}

fn emails(state: &Arc<AppState>) -> Plan {
    let [drafts, archive] = ["Drafts", "Archive"].map(|name| mailbox_id(state, "user", name));
    let old = stored(state, "user", "Drafts", "old");
    let gone = stored(state, "user", "Drafts", "gone");
    let calls = json!([["Email/set", {
        "create": {
            "one": draft("one", std::slice::from_ref(&drafts)),
            "two": draft("two", &[drafts, archive.clone()]),
        },
        "update": {old: {"mailboxIds": {archive: true}, "keywords": {"$seen": true}}},
        "destroy": [gone],
    }, "0"], ["Email/set", {
        "create": {"three": draft("three", &[mailbox_id(state, "user", "Drafts")])},
    }, "1"]]);
    (calls, None)
}

fn email_import(state: &Arc<AppState>) -> Plan {
    let blob = stored(state, "user", "Drafts", "kept");
    let to = json!({mailbox_id(state, "user", "Archive"): true, mailbox_id(state, "user", "Junk"): true});
    let calls = json!([["Email/import", {
        "emails": {
            "a": {"blobId": blob, "mailboxIds": to},
            "b": {"blobId": blob, "mailboxIds": to},
        },
    }, "0"]]);
    (calls, None)
}

/// A folder of the friend that the user may do everything with.
fn shared_folder(state: &AppState) -> String {
    imap_state::create_folder(&state.mail_root, D, "friend", "Team").unwrap();
    let id = mailbox_id(state, "friend", "Team");
    let all = acl::Rights::parse("lrswipkxte").unwrap();
    acl::set_rights(&state.db_path, FRIEND, &id, USER, all).unwrap();
    id
}

fn email_copy(state: &Arc<AppState>) -> Plan {
    let team = shared_folder(state);
    let original = stored(state, "friend", "Team", "news");
    let args = json!({
        "fromAccountId": account_id(FRIEND),
        "accountId": account_id(USER),
        "create": {"c": {"id": original, "mailboxIds": {mailbox_id(state, "user", "Archive"): true}}},
        "onSuccessDestroyOriginal": true,
    });
    assert!(!team.is_empty());
    let implied = json!(["Email/set", {"accountId": account_id(FRIEND), "destroy": [original]}]);
    (json!([["Email/copy", args, "0"]]), Some(implied))
}

fn mailboxes(state: &Arc<AppState>) -> Plan {
    for name in ["Plans", "Old", "Old/Older"] {
        imap_state::create_folder(&state.mail_root, D, "user", name).unwrap();
    }
    let [plans, old, older] =
        ["Plans", "Old", "Old/Older"].map(|name| mailbox_id(state, "user", name));
    let calls = json!([["Mailbox/set", {
        "create": {"a": {"name": "New", "isSubscribed": true}, "b": {"name": "Quiet"},
            "0": {"name": "Below", "parentId": "#a"}, "1": {"name": "Beneath", "parentId": "#0"}},
        "update": {plans: {"name": "Projects", "isSubscribed": false}},
        "destroy": [old, older],
    }, "0"]]);
    (calls, None)
}

fn shared_mailboxes(state: &Arc<AppState>) -> Plan {
    let team = shared_folder(state);
    imap_state::create_folder(&state.mail_root, D, "friend", "Team/Old").unwrap();
    let old = mailbox_id(state, "friend", "Team/Old");
    let all = acl::Rights::parse("lrswipkxte").unwrap();
    acl::set_rights(&state.db_path, FRIEND, &old, USER, all).unwrap();
    let calls = json!([["Mailbox/set", {
        "accountId": account_id(FRIEND),
        "create": {"a": {"name": "New", "parentId": team}},
        "destroy": [old],
    }, "0"]]);
    (calls, None)
}

fn settings(state: &Arc<AppState>) -> Plan {
    let create = |name: &str| json!({"create": {"i": {"name": name, "email": USER}}});
    let ids = ["Renamed", "Gone"].map(|name| {
        let made = ask(state, "Identity/set", create(name));
        made["created"]["i"]["id"].as_str().unwrap().to_string()
    });
    let mut identities = create("New");
    identities["update"] = json!({ids[0].clone(): {"name": "Better"}});
    identities["destroy"] = json!([ids[1]]);
    let vacation = json!({"update": {"singleton": {"isEnabled": true, "subject": "Away"}}});
    let calls = json!([
        ["Identity/set", identities, "0"],
        ["VacationResponse/set", vacation, "1"],
    ]);
    (calls, None)
}

/// Collections of `kind` and objects in them, to create, change and remove.
fn collections(state: &Arc<AppState>, kinds: [&str; 2], object: fn(&str, &str) -> Value) -> Plan {
    let [collection, item] = kinds.map(|kind| format!("{kind}/set"));
    let made = ask(
        state,
        &collection,
        json!({"create": {"a": {"name": "Home"}, "b": {"name": "Gone"}}}),
    );
    let [home, gone] = ["a", "b"].map(|key| made["created"][key]["id"].as_str().unwrap());
    let objects = ask(
        state,
        &item,
        json!({"create": {"a": object(home, "old"), "b": object(home, "gone")}}),
    );
    let [old, lost] = ["a", "b"].map(|key| objects["created"][key]["id"].as_str().unwrap());
    let changed = object(home, "changed");
    let patch: Map<String, Value> = ["name", "title"]
        .into_iter()
        .filter_map(|key| Some((key.to_string(), changed.get(key)?.clone())))
        .collect();
    let calls = json!([
        [collection, {
            "create": {"n": {"name": "New"}},
            "update": {home: {"name": "House"}},
            "destroy": [gone],
        }, "0"],
        [item, {
            "create": {"n": object(home, "new"), "m": object(home, "more")},
            "update": {old: patch},
            "destroy": [lost],
        }, "1"],
    ]);
    (calls, None)
}

fn contacts(state: &Arc<AppState>) -> Plan {
    collections(state, ["AddressBook", "ContactCard"], |book, name| {
        json!({
            "addressBookIds": {book: true},
            "uid": format!("uid-{name}"),
            "name": {"full": name},
        })
    })
}

fn calendars(state: &Arc<AppState>) -> Plan {
    collections(state, ["Calendar", "CalendarEvent"], |calendar, title| {
        json!({
            "calendarIds": {calendar: true},
            "@type": "Event",
            "uid": format!("uid-{title}"),
            "title": title,
            "start": "2026-11-02T10:00:00",
            "timeZone": "Europe/Copenhagen",
            "duration": "PT1H",
        })
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_sent_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable, Lock::Passing];
    everything_is_done_once(submission_now, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_scheduled_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable];
    everything_is_done_once(submission_later, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_cancelled_or_not() {
    let locks = [Lock::Mailbox, Lock::Unreadable];
    let there = everything_is_done_once(submission_cancelled, &locks).await;
    // Of the other one only the record was removed: it is still sent.
    assert!(there.contains(&"1 held".to_string()), "{there:?}");
    assert!(there.contains(&"submission \"canceled\"".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn emails_are_stored_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable, Lock::Passing];
    everything_is_done_once(emails, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn emails_are_imported_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable];
    everything_is_done_once(email_import, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn emails_are_copied_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable];
    everything_is_done_once(email_copy, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mailboxes_are_made_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable, Lock::Accounts];
    everything_is_done_once(mailboxes, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_mailboxes_are_made_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable, Lock::Accounts];
    everything_is_done_once(shared_mailboxes, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_are_changed_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable, Lock::Accounts];
    everything_is_done_once(settings, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn contacts_are_stored_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable];
    everything_is_done_once(contacts, &locks).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_are_stored_once() {
    let locks = [Lock::Mailbox, Lock::Unreadable];
    everything_is_done_once(calendars, &locks).await;
}

/// Make one call while `meanwhile` happens, after the call read the state it
/// starts from. Returns the answer and what an app then hears of, asking from
/// the new state until there is nothing more.
fn beside(
    state: &Arc<AppState>,
    kind: &str,
    args: Value,
    meanwhile: Option<fn(&AppState)>,
) -> (Value, Vec<Value>) {
    let user = user_for(USER).unwrap();
    let accounts = accounts(state, &user).unwrap();
    let mut ctx = Ctx::new(state.clone(), user, accounts);
    let (other, mut meanwhile) = (state.clone(), meanwhile);
    hooks::on_step(Some(Box::new(move |step| {
        if step == "object"
            && let Some(work) = meanwhile.take()
        {
            // On another thread, where this hook is not.
            let state = other.clone();
            std::thread::spawn(move || work(&state)).join().unwrap();
        }
    })));
    let request = json!({
        "using": [super::CORE, super::MAIL, super::CONTACTS, super::CALENDARS],
        "methodCalls": [[format!("{kind}/set"), args, "0"]],
    });
    let answer = process(&mut ctx, &request).unwrap();
    hooks::on_step(None);
    let answer = answer["methodResponses"][0][1].clone();
    let mut since = answer["newState"].clone();
    let mut heard = Vec::new();
    for _ in 0..5 {
        let changes = ask(
            state,
            &format!("{kind}/changes"),
            json!({"sinceState": since}),
        );
        for list in ["created", "updated", "destroyed"] {
            heard.extend(changes[list].as_array().unwrap().clone());
        }
        if changes["newState"] == since {
            return (answer, heard);
        }
        since = changes["newState"].clone();
    }
    panic!("{kind}: there is always more");
}

fn store_of(state: &AppState) -> rmail_common::sqlite_pool::SqliteConnection {
    rmail_common::jmap::store::open(&state.mail_root, D, "user").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn what_changes_during_a_call_is_heard_of() {
    use rmail_common::dav::store::{self, Kind};
    let dir = tempfile::tempdir().unwrap();
    let state = state(&dir, Some(([127, 0, 0, 1], 1).into()));
    let append = |state: &AppState, subject: &str| {
        let message = format!("From: a@b.test\r\nSubject: {subject}\r\n\r\nx\r\n");
        let root = &state.mail_root;
        imap_state::append_message(root, D, "user", "INBOX", message.as_bytes(), Vec::new())
            .unwrap();
    };
    append(&state, "First");
    let email = ask(&state, "Email/query", json!({}))["ids"][0].clone();
    let email = email.as_str().unwrap();
    let id_of = |kind: &str| {
        let list = ask(&state, &format!("{kind}/get"), json!({}))["list"].clone();
        list[0]["id"].as_str().unwrap().to_string()
    };
    let (book, calendar) = (id_of("AddressBook"), id_of("Calendar"));
    let card = json!({"addressBookIds": {book: true}, "name": {"full": "Mine"}});
    let event = json!({
        "calendarIds": {calendar: true}, "@type": "Event", "title": "Mine",
        "start": "2026-11-02T10:00:00", "timeZone": "Europe/Copenhagen", "duration": "PT1H",
    });
    type Meanwhile = fn(&AppState);
    let cases: [(&str, Value, Meanwhile); 6] = [
        (
            "Email",
            json!({"update": {email: {"keywords/$flagged": true}}}),
            |state| {
                let message = b"From: a@b.test\r\nSubject: Second\r\n\r\nx\r\n";
                let root = &state.mail_root;
                imap_state::append_message(root, D, "user", "INBOX", message, Vec::new()).unwrap();
            },
        ),
        (
            "Mailbox",
            json!({"create": {"n": {"name": "Mine"}}}),
            |state| {
                imap_state::create_folder(&state.mail_root, D, "user", "Theirs").unwrap();
            },
        ),
        ("ContactCard", json!({"create": {"n": card}}), |state| {
            let conn = store_of(state);
            let book = store::collections(&conn, Kind::AddressBook)
                .unwrap()
                .remove(0);
            let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:theirs\r\nFN:Theirs\r\nN:Theirs;;;;\r\nEND:VCARD\r\n";
            let stored = store::put(&conn, &book, "theirs.vcf", card, &|_| true);
            stored.unwrap().unwrap();
        }),
        ("CalendarEvent", json!({"create": {"n": event}}), |state| {
            let conn = store_of(state);
            let calendar = store::default_calendar(&conn).unwrap();
            let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:theirs\r\n\
                DTSTART:20261224T100000Z\r\nSUMMARY:Theirs\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
            let stored = store::put(&conn, &calendar, "theirs.ics", event, &|_| true);
            stored.unwrap().unwrap();
        }),
        (
            "AddressBook",
            json!({"create": {"n": {"name": "Mine"}}}),
            |state| {
                store::create(&store_of(state), Kind::AddressBook, "theirs", None, &[]).unwrap();
            },
        ),
        (
            "Calendar",
            json!({"create": {"n": {"name": "Mine"}}}),
            |state| {
                store::create(&store_of(state), Kind::Calendar, "theirs", None, &[]).unwrap();
            },
        ),
    ];
    for (kind, args, meanwhile) in cases {
        // Alone: the app is up to date with the answer.
        let (answer, heard) = beside(&state, kind, args.clone(), None);
        assert_ne!(answer["newState"], answer["oldState"], "{kind}: {answer}");
        assert!(heard.is_empty(), "{kind}: {heard:?}");
        let mut again = args;
        if kind == "Email" {
            again["update"][email] = json!({"keywords/$seen": true});
        }
        let (answer, heard) = beside(&state, kind, again, Some(meanwhile));
        let own = |id: &Value| {
            answer["created"]["n"]["id"] == *id || id.as_str().is_some_and(|id| id == email)
        };
        assert!(
            heard.iter().any(|id| !own(id)),
            "{kind}: {answer} {heard:?}"
        );
    }
}

/// Two apps change the same emails in different ways at the same time: neither
/// may take the state after its own call for all there is to know.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_to_the_same_email_is_heard_of() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(&dir, Some(([127, 0, 0, 1], 1).into()));
    let root = &state.mail_root;
    for subject in ["First", "Second"] {
        let message = format!("From: a@b.test\r\nSubject: {subject}\r\n\r\nx\r\n");
        imap_state::append_message(root, D, "user", "INBOX", message.as_bytes(), Vec::new())
            .unwrap();
    }
    let ids = ask(&state, "Email/query", json!({}))["ids"].clone();
    let mark = |keyword: &str| {
        let ids = ids.as_array().unwrap().iter();
        let marks = ids.map(|id| {
            let patch = json!({(format!("keywords/{keyword}")): true});
            (id.as_str().unwrap().to_string(), patch)
        });
        json!({"update": marks.collect::<Map<String, Value>>()})
    };
    let archive = mailbox_id(&state, "user", "Archive");
    let moved = json!({"update": {
        ids[0].as_str().unwrap(): {"mailboxIds": {archive: true}},
    }});
    // Another app adds a keyword, and takes it away again.
    fn theirs(state: &AppState, on: bool) {
        let listed = imap_state::Listed {
            mailbox: "INBOX",
            uidvalidity: None,
            uids: &[1, 2],
        };
        let root = &state.mail_root;
        imap_state::change_flags(root, D, "user", listed, &[("$theirs", on)]).unwrap();
    }
    type Meanwhile = fn(&AppState);
    let cases: [(Value, Meanwhile); 2] = [
        (mark("$mine"), |state| theirs(state, true)),
        (moved, |state| theirs(state, false)),
    ];
    for (later, (args, meanwhile)) in cases.into_iter().enumerate() {
        let (answer, heard) = beside(&state, "Email", args, Some(meanwhile));
        assert_eq!(answer["newState"], answer["oldState"], "{answer}");
        assert_eq!(heard.len(), 2, "{answer} {heard:?}");
        // Alone, it is up to date with the answer.
        let (answer, heard) = beside(&state, "Email", mark(&format!("$later{later}")), None);
        assert_ne!(answer["newState"], answer["oldState"], "{answer}");
        assert!(heard.is_empty(), "{answer} {heard:?}");
    }
}

/// A room answers in the organizer's own event, after it was stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_rooms_answer_is_heard_of() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(&dir, Some(([127, 0, 0, 1], 1).into()));
    let room = "room@example.test";
    rmail_common::db::add_mailbox(&state.db_path, room, Some("plain:x"), None, None).unwrap();
    let kind = Some(rmail_common::resources::ResourceKind::Room);
    rmail_common::resources::set(&state.db_path, room, kind).unwrap();
    let calendars = ask(&state, "Calendar/get", json!({}));
    let calendar = calendars["list"][0]["id"].as_str().unwrap();
    let event = json!({
        "calendarIds": {calendar: true}, "@type": "Event", "title": "Mine",
        "start": "2027-11-02T10:00:00", "timeZone": "Europe/Copenhagen", "duration": "PT1H",
        "participants": {"r": {
            "@type": "Participant", "roles": {"attendee": true},
            "calendarAddress": format!("mailto:{room}"),
        }},
    });
    let args = json!({"sendSchedulingMessages": true, "create": {"n": event}});
    let (answer, heard) = beside(&state, "CalendarEvent", args, None);
    assert_eq!(heard, [answer["created"]["n"]["id"].clone()], "{answer}");
}
