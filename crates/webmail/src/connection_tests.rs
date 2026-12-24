//! A request holds one connection for each database, however many calendars
//! and address books there are. A database has a few connections for everybody,
//! so requests that held more would keep each other waiting until they fail.

use std::path::Path;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Request;
use futures_util::future::join_all;
use rmail_common::dav::share::{self, Access};
use rmail_common::dav::store::{self, Kind};
use rmail_common::sqlite_pool::{self, SqliteConnection};
use rmail_common::{db, imap_state, resources};
use serde_json::{Value, json};

use crate::api::tests::{TestResponse, route};
use crate::busy_tests::{Mailbox, collection_sync, folder_sync};
use crate::eas::wbxml::{self, Element};

const D: &str = "example.test";
const USER: &str = "user@example.test";
const OTHER: &str = "other@example.test";
const ROOM: &str = "room@example.test";
/// Own ones and shared ones each.
const COLLECTIONS: usize = 30;
/// How many connections a database has.
const ALL: usize = 8;
/// How long a request waits for a connection. One that did, and then went on
/// without what it wanted, is found by that. Not with many clients at once: then
/// a slow machine takes as long.
const WAIT: Duration = Duration::from_secs(5);

fn event(uid: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
         DTSTAMP:20261001T000000Z\r\nDTSTART:20261224T100000Z\r\nDTEND:20261224T110000Z\r\n\
         SUMMARY:{uid}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn task(uid: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTODO\r\nUID:{uid}\r\n\
         DTSTAMP:20261001T000000Z\r\nSUMMARY:{uid}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
}

fn card(uid: &str) -> String {
    format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:{uid}\r\nN:{uid};;;;\r\nEND:VCARD\r\n")
}

fn open(root: &Path, local: &str) -> SqliteConnection {
    rmail_common::jmap::store::open(root, D, local).unwrap()
}

/// [`COLLECTIONS`] calendars and address books of the user and as many that a
/// colleague shares with them, an event, a task and a card in each, and a room.
fn mailbox() -> Mailbox {
    let mailbox = Mailbox::new();
    let (root, db) = (&mailbox.state.mail_root, &mailbox.state.db_path);
    for address in [OTHER, ROOM] {
        db::add_mailbox(db, address, Some("plain:x"), None, None).unwrap();
        let (local, _) = address.split_once('@').unwrap();
        imap_state::init_account(root, D, local).unwrap();
    }
    resources::set(db, ROOM, Some(resources::ResourceKind::Room)).unwrap();
    for local in ["user", "other"] {
        let conn = open(root, local);
        for number in 0..COLLECTIONS {
            let name = format!("c{number}");
            let put = |kind, objects: &[(String, String)]| {
                let collection = store::create(&conn, kind, &name, None, &[]).unwrap();
                for (name, data) in objects {
                    let stored = store::put(&conn, &collection, name, data, &|_| true);
                    stored.unwrap().unwrap();
                }
                if local == "other" {
                    let access = Some(Access::ReadWrite);
                    share::set_access(db, OTHER, collection.id, USER, access).unwrap();
                }
            };
            let id = format!("{local}-{number}");
            put(
                Kind::Calendar,
                &[
                    ("e.ics".into(), event(&format!("e-{id}"))),
                    ("t.ics".into(), task(&format!("t-{id}"))),
                ],
            );
            put(
                Kind::AddressBook,
                &[("a.vcf".into(), card(&format!("a-{id}")))],
            );
        }
    }
    mailbox
}

/// Take all connections but one of every database.
fn all_but_one(mailbox: &Mailbox) -> Vec<SqliteConnection> {
    let root = &mailbox.state.mail_root;
    let accounts = ["user", "other", "room"].map(|local| imap_state::state_db_path(root, D, local));
    let mut taken = Vec::new();
    for path in accounts.iter().chain([&mailbox.state.db_path]) {
        taken.extend((1..ALL).map(|_| sqlite_pool::connection(path).unwrap()));
    }
    taken
}

const RANGE: &str = "/api/events?from=1798000000&to=1799000000";

fn new_event(summary: &str, guests: &[&str]) -> Value {
    json!({
        "summary": summary, "location": "", "description": "",
        "start": 1_798_200_000, "end": 1_798_203_600, "all_day": false,
        "timezone": "Europe/Copenhagen", "repeat": "none", "attendees": guests,
    })
}

fn body(answer: &TestResponse) -> Value {
    serde_json::from_slice(&answer.body).unwrap_or_default()
}

/// Sends requests one after the other and notes what failed or waited.
struct Client<'a> {
    mailbox: &'a Mailbox,
    alone: bool,
    wrong: Vec<String>,
}

impl Client<'_> {
    async fn send(&mut self, name: &str, request: Request<Body>) -> TestResponse {
        let begun = Instant::now();
        let answer = route(request, &self.mailbox.state).await;
        let text = String::from_utf8_lossy(&answer.body);
        let took = begun.elapsed();
        let refused = ["serverUnavailable", "serverFail", "\"error\""]
            .iter()
            .any(|word| text.contains(word));
        if !(200..300).contains(&answer.status) || refused || (self.alone && took >= WAIT) {
            let line = format!("{name}: {} after {took:.1?}: {text:.300}", answer.status);
            self.wrong.push(line);
        }
        answer
    }

    async fn api(&mut self, method: &str, path: &str, body: Value) -> TestResponse {
        let request = self.mailbox.api(method, path, body);
        self.send(&format!("{method} {path}"), request).await
    }

    async fn dav(&mut self, method: &str, path: &str, body: &str, to: &str) -> TestResponse {
        let kind = match path.contains("outbox") {
            true => "text/calendar",
            false => "application/xml",
        };
        let mut request = self.mailbox.app(method, path, kind, body.into());
        if !to.is_empty() {
            let to = format!("https://mail.example.test{to}").parse().unwrap();
            request.headers_mut().insert("destination", to);
        }
        self.send(&format!("{method} {path} {to}"), request).await
    }

    async fn jmap(&mut self, calls: Value) -> Vec<Value> {
        let name = calls.to_string();
        let answer = self.send(&name, self.mailbox.jmap(calls)).await;
        let responses = body(&answer)["methodResponses"].clone();
        responses.as_array().cloned().unwrap_or_default()
    }

    async fn phone(&mut self, command: &str, body: &Element) -> Option<Element> {
        let answer = self.send(command, self.mailbox.phone(command, body)).await;
        wbxml::decode(&answer.body).ok()
    }

    fn check(self) {
        assert!(self.wrong.is_empty(), "\n{}", self.wrong.join("\n"));
    }

    async fn webmail(&mut self, tag: &str) {
        let listed = body(&self.api("GET", RANGE, Value::Null).await);
        let listed = listed["calendars"].as_array().map_or(0, Vec::len);
        assert!(listed >= 2 * COLLECTIONS, "{listed} calendars");
        for list in ["own:c3", "shared:other@example.test:c4"] {
            // Events, with a room that answers.
            let events = format!("/api/events/{list}");
            let title = format!("{tag} {list}");
            self.api("POST", &events, new_event(&title, &[ROOM])).await;
            let events = body(&self.api("GET", RANGE, Value::Null).await);
            let events = events["events"].as_array().cloned().unwrap_or_default();
            let made = events.iter().find(|e| e["details"]["summary"] == title);
            let made = made.unwrap_or_else(|| panic!("{title} is not listed: {events:?}"));
            let path = format!("/api/events/{list}/{}", made["name"].as_str().unwrap());
            let mut change = new_event(&title, &[ROOM, OTHER]);
            change["etag"] = made["etag"].clone();
            self.api("PUT", &path, change).await;
            let events = body(&self.api("GET", RANGE, Value::Null).await);
            let events = events["events"].as_array().cloned().unwrap_or_default();
            let made = events.iter().find(|e| e["details"]["summary"] == title);
            let etag = json!({ "etag": made.unwrap()["etag"] });
            self.api("DELETE", &path, etag).await;
            // Tasks.
            let task = json!({ "summary": title });
            let path = format!("/api/tasks/{list}");
            let made = body(&self.api("POST", &path, task).await);
            let path = format!("{path}/{}", made["name"].as_str().unwrap());
            self.api("DELETE", &path, Value::Null).await;
            // Contacts.
            let path = format!("/api/addressbook/{list}");
            let made = body(&self.api("POST", &path, json!({ "full_name": title })).await);
            let path = format!("{path}/{}", made["name"].as_str().unwrap_or("none"));
            self.api("DELETE", &path, json!({ "etag": made["etag"] }))
                .await;
        }
        for path in ["/api/tasks", "/api/addressbook", "/api/calendars"] {
            self.api("GET", path, Value::Null).await;
        }
    }

    async fn caldav(&mut self, tag: &str) {
        let home = format!("/dav/calendars/{USER}/");
        let listed = self.dav("PROPFIND", &home, "", "").await;
        let listed = String::from_utf8_lossy(&listed.body)
            .matches("<d:response>")
            .count();
        assert!(listed >= 2 * COLLECTIONS, "{listed} calendars");
        self.dav("PROPFIND", &format!("/dav/addressbooks/{USER}/"), "", "")
            .await;
        let shared = |name: &str| format!("{home}{OTHER}~{name}/");
        let own = |name: &str| format!("{home}{name}/");
        let (a, b) = (own("c5"), own("c6"));
        let (c, d) = (shared("c5"), shared("c6"));
        let file = format!("{tag}.ics");
        self.dav("PUT", &format!("{a}{file}"), &event(tag), "")
            .await;
        for (from, to) in [(&a, &b), (&b, &c), (&c, &d), (&d, &a)] {
            let (from, to) = (format!("{from}{file}"), format!("{to}{file}"));
            self.dav("MOVE", &from, "", &to).await;
        }
        self.dav("DELETE", &format!("{a}{file}"), "", "").await;
        let changes = r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token/><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>"#;
        self.dav("REPORT", &c, changes, "").await;
    }

    async fn mail_app(&mut self, tag: &str) {
        let got = self
            .jmap(json!([
                ["Calendar/get", {}, "0"],
                ["CalendarEvent/query", {}, "1"],
                ["AddressBook/get", {}, "2"],
                ["ContactCard/get", {}, "3"],
                ["Mailbox/get", {}, "4"],
                ["Email/query", {}, "5"],
            ]))
            .await;
        let calendars = got[0][1]["list"].as_array().unwrap();
        assert!(calendars.len() >= COLLECTIONS, "{}", calendars.len());
        let id = |list: &Value, name: &str| {
            let list = list["list"].as_array().unwrap();
            let found = list.iter().find(|one| one["name"] == name);
            found.unwrap()["id"].as_str().unwrap().to_string()
        };
        let (calendar, book) = (id(&got[0][1], "c7"), id(&got[2][1], "c7"));
        let guest = |address: &str| {
            json!({
                "@type": "Participant", "calendarAddress": format!("mailto:{address}"),
                "roles": { "attendee": true }
            })
        };
        let made = self
            .jmap(json!([
                ["CalendarEvent/set", { "sendSchedulingMessages": true, "create": { "e": {
                    "@type": "Event", "calendarIds": { calendar: true }, "title": tag,
                    "start": "2027-01-10T10:00:00", "timeZone": "Europe/Copenhagen",
                    "duration": "PT1H",
                    "participants": { "r": guest(ROOM), "o": guest(OTHER) },
                } } }, "0"],
                ["ContactCard/set", { "create": { "c": {
                    "@type": "Card", "version": "1.0", "addressBookIds": { book: true },
                    "name": { "full": tag },
                } } }, "1"],
                ["Mailbox/set", { "create": { "m": { "name": tag } } }, "2"],
            ]))
            .await;
        let created = |at: usize, key: &str| {
            let id = made[at][1]["created"][key]["id"].as_str();
            id.unwrap_or_else(|| panic!("{}", made[at])).to_string()
        };
        let (event, card, folder) = (created(0, "e"), created(1, "c"), created(2, "m"));
        self.jmap(json!([
            ["CalendarEvent/set", { "sendSchedulingMessages": true,
                "update": { &event: { "title": format!("{tag} 2") } } }, "0"],
            ["CalendarEvent/set", { "sendSchedulingMessages": true, "destroy": [event] }, "1"],
            ["ContactCard/set", { "destroy": [card] }, "2"],
            ["Mailbox/set", { "destroy": [folder] }, "3"],
        ]))
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_free_connection_is_enough() {
    let mailbox = mailbox();
    let _taken = all_but_one(&mailbox);
    let mut client = Client {
        mailbox: &mailbox,
        alone: true,
        wrong: Vec::new(),
    };
    client.webmail("one").await;
    client.caldav("one").await;
    client.mail_app("one").await;
    let folders = client.phone("FolderSync", &folder_sync("0")).await;
    let folders = folders.unwrap();
    let calendar = folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .find(|add| add.value("FolderHierarchy:DisplayName").as_deref() == Some("Calendar"))
        .and_then(|add| add.value("FolderHierarchy:ServerId"))
        .unwrap();
    for key in ["0", "1"] {
        let sync = collection_sync(&calendar, key, None);
        client.phone("Sync", &sync).await;
    }
    client.check();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_clients_do_not_keep_each_other_waiting() {
    let mailbox = mailbox();
    let clients = (0..ALL).map(|number| {
        let mut client = Client {
            mailbox: &mailbox,
            alone: false,
            wrong: Vec::new(),
        };
        async move {
            let tag = format!("client{number}");
            // Not all in step.
            for turn in 0..3 {
                match (number + turn) % 3 {
                    0 => client.webmail(&tag).await,
                    1 => client.caldav(&tag).await,
                    _ => client.mail_app(&tag).await,
                }
            }
            client.wrong
        }
    });
    let wrong = join_all(clients).await.concat();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
