use std::path::PathBuf;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::send::{Text, post};
use super::*;
use crate::config::{Config, SecretString};

const NOW: i64 = 1_800_000_000;
const MINUTE: i64 = 60;
const LOOK: i64 = 5 * MINUTE;
const ADMIN: &str = "admin@example.com";

struct Server {
    dir: tempfile::TempDir,
    alerts: AlertsConfig,
    now: i64,
}

impl Server {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = Self {
            alerts: AlertsConfig {
                enabled: true,
                email: vec![ADMIN.to_string()],
                ..Default::default()
            },
            dir,
            now: NOW,
        };
        // As an earlier version leaves it: without the tables.
        crate::db::init_db(server.db()).unwrap();
        server
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("rmail.db")
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("mail")
    }

    fn config(&self) -> Config {
        let file = json!({"global": {"db_path": self.db(), "mail_root": self.root()}});
        let mut config = crate::settings::resolve_config(file, "test").unwrap();
        config.global.hostname = Some("mail.example.com".to_string());
        config.alerts = self.alerts.clone();
        config
    }

    /// One look that finds `checks`, five minutes after the one before.
    fn look(&mut self, checks: &[Check]) {
        self.now += LOOK;
        note(&self.db(), &self.alerts, &report(checks), self.now).unwrap();
    }

    fn looks(&mut self, times: usize, checks: &[Check]) {
        for _ in 0..times {
            self.look(checks);
        }
    }

    /// The messages made so far, the oldest first, each as its alerts.
    fn told(&self) -> Vec<Vec<(String, Event)>> {
        let conn = Connection::open(self.db()).unwrap();
        let mut statement = conn
            .prepare("SELECT message FROM alert_messages ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|message| {
                super::send::items(&message.unwrap())
                    .into_iter()
                    .map(|item| (item.key, item.event))
                    .collect()
            })
            .collect()
    }

    fn open(&self) -> Vec<String> {
        let status = status(&self.db()).unwrap();
        status.open.into_iter().map(|open| open.key).collect()
    }
}

fn report(checks: &[Check]) -> Report {
    let mut checks = checks.to_vec();
    if !checks.iter().any(|check| check.id == "data_readable") {
        checks.push(check("data_readable", Outcome::Ok));
    }
    Report {
        version: "1",
        hostname: "mail.example.com".into(),
        checked_at: NOW,
        looked_up_at: None,
        summary: Default::default(),
        checks,
    }
}

fn check(id: &str, result: Outcome) -> Check {
    Check::new(id, id, result, "Something about it.")
}

fn disk(result: Outcome) -> Vec<Check> {
    vec![check("disk_space", result)]
}

fn one(key: &str, event: Event) -> Vec<(String, Event)> {
    vec![(key.to_string(), event)]
}

#[test]
fn told_once_when_it_begins_reminded_daily_and_told_once_when_it_is_over() {
    let mut server = Server::new();
    let full = disk(Outcome::Warning);
    server.looks(2, &full);
    assert!(server.told().is_empty());
    assert!(server.open().is_empty());
    server.look(&full);
    assert_eq!(server.told(), [one("disk_space", Event::New)]);
    assert_eq!(server.open(), ["disk_space"]);
    // Two and a half days.
    server.looks(60 * 12, &full);
    let reminders = vec![one("disk_space", Event::Reminder); 2];
    assert_eq!(server.told()[1..], reminders);

    // It is not over at once either.
    server.looks(3, &disk(Outcome::Ok));
    assert_eq!(server.told().len(), 3);
    assert_eq!(server.open(), ["disk_space"]);
    server.looks(20, &disk(Outcome::Ok));
    assert_eq!(server.told().len(), 4);
    assert_eq!(server.told()[3], one("disk_space", Event::Over));
    assert!(server.open().is_empty());
}

#[test]
fn what_is_over_soon_is_not_told() {
    let mut server = Server::new();
    let (bad, good) = (disk(Outcome::Problem), disk(Outcome::Ok));
    // A restart now and then.
    for _ in 0..10 {
        server.looks(2, &bad);
        server.looks(5, &good);
    }
    assert!(server.told().is_empty());
    // One that never holds is told, and once.
    for _ in 0..30 {
        server.look(&bad);
        server.look(&good);
    }
    assert_eq!(server.told(), [one("disk_space", Event::New)]);
    // Looks in quick succession, as after restarts of the console, do not
    // make it last.
    let mut server = Server::new();
    for _ in 0..10 {
        server.now += 1 - LOOK;
        server.look(&bad);
    }
    assert!(server.told().is_empty());
}

#[test]
fn what_gets_worse_is_told_again_but_not_what_goes_back_and_forth() {
    let mut server = Server::new();
    server.looks(3, &disk(Outcome::Warning));
    server.look(&disk(Outcome::Problem));
    server.looks(3, &disk(Outcome::Warning));
    assert_eq!(server.told().len(), 1);
    server.looks(3, &disk(Outcome::Problem));
    assert_eq!(server.told()[1..], [one("disk_space", Event::Worse)]);
    for _ in 0..5 {
        server.looks(3, &disk(Outcome::Warning));
        server.looks(3, &disk(Outcome::Problem));
    }
    assert_eq!(server.told().len(), 2);
}

#[test]
fn without_an_answer_nothing_begins_and_nothing_is_over() {
    let mut server = Server::new();
    server.looks(5, &disk(Outcome::NotChecked));
    assert!(server.told().is_empty());
    server.looks(3, &disk(Outcome::Problem));
    server.looks(20, &disk(Outcome::NotChecked));
    assert_eq!(server.told().len(), 1);
    // The check is missing, as the domains could not be read.
    let mut server = Server::new();
    let domain = check("mx:example.com", Outcome::Problem);
    server.looks(3, &[domain]);
    server.looks(9, &[check("data_readable", Outcome::NotChecked)]);
    assert_eq!(server.open(), ["mx:example.com"]);
    // The domain is gone.
    server.looks(9, &[]);
    assert_eq!(server.told()[1..], [one("mx:example.com", Event::Over)]);
}

#[test]
fn each_service_is_told_by_itself() {
    let mut server = Server::new();
    let down = |names: &[&str]| {
        vec![check("services", Outcome::Problem).names(names.iter().copied().map(String::from))]
    };
    server.looks(3, &down(&["smtpd"]));
    server.looks(3, &down(&["smtpd", "imapd"]));
    server.looks(4, &down(&["imapd"]));
    assert_eq!(
        server.told(),
        [
            one("services:smtpd", Event::New),
            one("services:imapd", Event::New),
            one("services:smtpd", Event::Over),
        ]
    );
    server.looks(9, &[check("services", Outcome::NotChecked)]);
    assert_eq!(server.open(), ["services:imapd"]);
}

#[test]
fn the_choice_decides_which_warnings_count() {
    let checks = [
        check("spam_filter", Outcome::Warning),
        check("message_size", Outcome::Advice),
        check("alerts", Outcome::Problem),
        check("backup", Outcome::Advice),
        check("lmtp_exposed", Outcome::Problem),
    ];
    let mut server = Server::new();
    server.looks(3, &checks);
    assert_eq!(server.open(), ["lmtp_exposed", "backup"]);
    server.alerts.about = AlertsAbout::All;
    server.looks(3, &checks);
    assert_eq!(server.open(), ["lmtp_exposed", "backup", "spam_filter"]);
    // With fewer wanted again, nobody hears that it is over while it is not.
    server.alerts.about = AlertsAbout::Important;
    server.looks(20, &checks);
    assert!(server.open().contains(&"spam_filter".to_string()));
    assert_eq!(server.told().len(), 2);
    // Of what may be meant to be so, there is no reminder.
    server.looks(24 * 12, &checks);
    assert_eq!(server.told()[2], one("lmtp_exposed", Event::Reminder));

    let mut dismissed = check("backup", Outcome::Advice);
    dismissed.dismissed = true;
    let mut server = Server::new();
    server.looks(3, &[dismissed]);
    assert!(server.open().is_empty());
}

#[test]
fn turned_off_it_is_followed_but_not_told() {
    let mut server = Server::new();
    server.alerts.enabled = false;
    server.looks(30, &disk(Outcome::Problem));
    assert_eq!(server.open(), ["disk_space"]);
    assert!(server.told().is_empty());
    server.alerts.enabled = true;
    server.look(&disk(Outcome::Problem));
    assert_eq!(server.told(), [one("disk_space", Event::New)]);
}

#[test]
fn one_message_for_all_there_is_and_one_reminder_a_day() {
    let mut server = Server::new();
    let bad = [
        check("disk_space", Outcome::Warning),
        check("queue", Outcome::Warning),
    ];
    server.looks(3, &bad[..1]);
    server.looks(3, &bad);
    server.looks(2 * 24 * 12, &bad);
    let told = server.told();
    assert_eq!(told.len(), 4, "{told:?}");
    assert!(
        told[2..]
            .iter()
            .flatten()
            .all(|(_, event)| *event == Event::Reminder)
    );
    assert_eq!(told[3].len(), 2);
}

/// A server without a battery for its clock begins anywhere.
#[test]
fn reminders_go_on_after_the_clock_was_ahead() {
    let mut server = Server::new();
    let full = disk(Outcome::Warning);
    server.now += 5 * 365 * DAY;
    server.looks(3 + 2 * 24 * 12, &full);
    let before = server.told().len();
    assert_eq!(
        server.told()[before - 1],
        one("disk_space", Event::Reminder)
    );
    // Right again: from now on it is a reminder a day.
    server.now = NOW;
    server.looks(24 * 12 - 2, &full);
    assert_eq!(server.told().len(), before);
    server.looks(3 + 24 * 12, &full);
    let reminders = vec![one("disk_space", Event::Reminder); 2];
    assert_eq!(server.told()[before..], reminders);
    let status = status(&server.db()).unwrap();
    assert!(status.open[0].since <= server.now);
    // What had to wait then waits no longer than ever.
    assert!(status.messages.iter().all(|message| {
        message.next_attempt.is_none_or(|next| next <= server.now) && message.made_at <= server.now
    }));
    // And something that began then is over in time.
    server.now += 5 * 365 * DAY;
    server.look(&disk(Outcome::Ok));
    server.now = NOW + 10 * DAY;
    server.looks(5, &disk(Outcome::Ok));
    assert!(server.open().is_empty());
}

#[tokio::test]
async fn what_waits_to_be_sent_is_not_dropped_for_the_list() {
    let mut server = Server::new();
    server.alerts.email = (0..10).map(|n| format!("ops{n}@example.org")).collect();
    let mut bad = Vec::new();
    for id in ["disk_space", "queue", "backup", "data", "mx", "tls", "dkim"] {
        bad.push(check(id, Outcome::Problem));
        server.looks(3, &bad);
    }
    assert_eq!(server.told().len(), 70);
    due(&server.config(), server.now).await.unwrap();
    let conn = Connection::open(server.db()).unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    let sent = "SELECT COUNT(*) FROM alert_messages WHERE sent_at IS NOT NULL";
    assert_eq!(count(sent), 70);
    // Those that are done make room with the next one.
    bad.push(check("spf", Outcome::Problem));
    server.looks(3, &bad);
    assert_eq!(server.told().len(), 50);
    assert_eq!(count(sent), 40);
}

#[tokio::test]
async fn mail_to_this_server_is_filed_without_the_queue_and_only_once() {
    let mut server = Server::new();
    crate::db::add_mailbox(server.db(), ADMIN, None, None, None).unwrap();
    server.alerts.email.push("ops@example.org".into());
    server.looks(3, &disk(Outcome::Problem));
    // Each starts from what is stored, as after a restart.
    for _ in 0..3 {
        due(&server.config(), server.now).await.unwrap();
        server.look(&disk(Outcome::Problem));
    }
    let (_, messages) =
        crate::imap_state::load_folder(&server.root(), "example.com", "admin", "INBOX").unwrap();
    assert_eq!(messages.len(), 1);
    let queued = std::fs::read_dir(server.root().join("outbound/maildrop/queue"))
        .unwrap()
        .filter(|entry| {
            let path = entry.as_ref().unwrap().path();
            path.extension().is_some_and(|extension| extension == "eml")
        })
        .count();
    assert_eq!(queued, 1);
    let messages = status(&server.db()).unwrap().messages;
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().all(|message| message.sent_at.is_some()));
    let of = |to: &str| messages.iter().find(|it| it.recipient == to).unwrap();
    assert!(of("ops@example.org").tracking_id.is_some());
    assert!(of(ADMIN).tracking_id.is_none());
}

#[tokio::test]
async fn what_cannot_be_sent_is_tried_again_and_given_up_after_a_day() {
    let mut server = Server::new();
    // The domain is here, the address is not.
    crate::db::add_mailbox(server.db(), "other@example.com", None, None, None).unwrap();
    server.looks(3, &disk(Outcome::Problem));
    due(&server.config(), server.now).await.unwrap();
    let failed = &status(&server.db()).unwrap().messages[0];
    assert!(failed.error.as_ref().unwrap().contains("no such address"));
    assert_eq!(failed.next_attempt, Some(server.now + LOOK));
    let conn = Connection::open(server.db()).unwrap();
    assert_eq!(undelivered(&conn).unwrap()[0].0, ADMIN);

    let mut tries = 1;
    for hour in 1..48 {
        due(&server.config(), server.now + hour * 3600)
            .await
            .unwrap();
        tries += 1;
        if status(&server.db()).unwrap().messages[0]
            .next_attempt
            .is_none()
        {
            break;
        }
    }
    assert!(tries < 30, "it is tried forever");
    crate::db::add_mailbox(server.db(), ADMIN, None, None, None).unwrap();
    due(&server.config(), server.now + 60 * 3600).await.unwrap();
    assert!(status(&server.db()).unwrap().messages[0].sent_at.is_none());

    // One that waits is not for somebody who was taken off the settings.
    server.looks(20, &disk(Outcome::Ok));
    server.alerts.email = vec!["new@example.org".into()];
    due(&server.config(), server.now).await.unwrap();
    assert_eq!(status(&server.db()).unwrap().messages.len(), 1);
}

#[tokio::test]
async fn a_message_that_was_being_sent_when_the_console_ended_is_not_sent_again() {
    let mut server = Server::new();
    crate::db::add_mailbox(server.db(), ADMIN, None, None, None).unwrap();
    server.looks(3, &disk(Outcome::Problem));
    let conn = Connection::open(server.db()).unwrap();
    // What claiming it leaves behind.
    conn.execute_batch(
        "UPDATE alert_messages SET attempts = 1, next_attempt = NULL, error = 'stopped'",
    )
    .unwrap();
    due(&server.config(), server.now + DAY).await.unwrap();
    assert!(
        crate::imap_state::load_folder(&server.root(), "example.com", "admin", "INBOX")
            .map_or(0, |(_, messages)| messages.len())
            == 0
    );
    assert!(status(&server.db()).unwrap().messages[0].error.is_some());
}

#[test]
fn settings_that_cannot_work_are_refused() {
    let with = |change: &dyn Fn(&mut AlertsConfig)| {
        let mut config = AlertsConfig::default();
        change(&mut config);
        validate_config(&config).map_err(|error| format!("{error:#}"))
    };
    let webhook = |url: &str| {
        with(&|config| config.webhook_url = Some(SecretString(url.to_string()))).map(|_| ())
    };
    assert!(with(&|_| ()).is_ok());
    assert!(with(&|config| config.enabled = true).is_err());
    assert!(webhook("https://chat.example.com/hooks/SECRET").is_ok());
    // In the server's own network, which is where many run their own.
    assert!(webhook("https://192.168.1.20:8443/SECRET").is_ok());
    let long = format!("https://chat.example.com/{}", "SECRET".repeat(400));
    for url in [
        "http://chat.example.com/SECRET",
        "file:///etc/SECRET",
        "SECRET",
        "https://",
        &long,
    ] {
        let error = webhook(url).unwrap_err();
        assert!(!error.contains("SECRET"), "{error}");
    }
    for address in [
        "admin",
        "a@example.com\r\nBcc: b@example.com",
        "a b@example.com",
        "<a@example.com>",
        "ä@example.com",
        "",
    ] {
        let refused = with(&|config| config.email = vec![address.to_string()]);
        assert!(refused.is_err(), "{address:?}");
    }
    assert!(with(&|config| config.email = vec![ADMIN.to_string(); 11]).is_err());

    // The way the console sets them, none of which can show the webhook.
    let server = Server::new();
    let mut conn = crate::settings::open(server.db()).unwrap();
    let change = |key: &str, value| [(key.to_string(), value)].into();
    let mut set = |key, value| crate::settings::update(&mut conn, &change(key, value));
    assert!(set("alerts.enabled", json!(true)).is_err());
    set(
        "alerts.webhook_url",
        json!("https://chat.example.com/SECRET"),
    )
    .unwrap();
    set("alerts.enabled", json!(true)).unwrap();
    let conn = crate::settings::open(server.db()).unwrap();
    let shown = serde_json::to_string(&crate::settings::describe(&conn).unwrap()).unwrap();
    assert!(!shown.contains("SECRET"));
    let config = crate::settings::alerts(&conn).unwrap();
    assert!(config.enabled);
    assert!(!format!("{config:?}").contains("SECRET"));
}

/// Answers one request with `answer`, and returns the request.
async fn webhook(answer: &'static str) -> (reqwest::Url, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/SECRET", listener.local_addr().unwrap());
    let served = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 65_536];
        let mut length = 0;
        while !String::from_utf8_lossy(&request[..length]).ends_with("}") {
            length += stream.read(&mut request[length..]).await.unwrap();
        }
        stream.write_all(answer.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&request[..length]).into_owned()
    });
    (url.parse().unwrap(), served)
}

fn text(event: Event) -> Text {
    Text {
        host: "mail.example.com".into(),
        at: NOW,
        id: "1".into(),
        items: vec![Item {
            key: "disk_space".into(),
            event,
            level: Level::Problem,
            title: "Disk space\r\nBcc: x@example.org ü".into(),
            detail: "Full. \u{fc}".into(),
            since: NOW - 600,
        }],
        test: false,
    }
}

#[tokio::test]
async fn the_webhook_gets_the_message_and_its_answer_stays_unread() {
    let (url, served) = webhook("HTTP/1.1 204 No Content\r\n\r\n").await;
    post(url, &text(Event::New).json()).await.unwrap();
    let request = served.await.unwrap();
    let (_, body) = request.split_once("\r\n\r\n").unwrap();
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["alerts"][0]["key"], "disk_space");
    assert_eq!(body["alerts"][0]["event"], "new");
    assert_eq!(body["server"], "mail.example.com");

    // Longer than it sends, which would never end if it were read.
    let (url, _served) =
        webhook("HTTP/1.1 500 Oops\r\nContent-Length: 99999999999\r\n\r\nWITHIN").await;
    let error = format!("{:#}", post(url, &json!({})).await.unwrap_err());
    assert_eq!(error, "the webhook answered with HTTP 500");

    let (address, reached) = crate::redirects::tests::redirecting(307).await;
    let url = format!("{address}/SECRET").parse().unwrap();
    let error = format!("{:#}", post(url, &json!({})).await.unwrap_err());
    assert!(error.contains("redirect"), "{error}");
    assert!(!error.contains("SECRET"), "{error}");
    assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 0);

    let error = post("http://127.0.0.1:1/SECRET".parse().unwrap(), &json!({})).await;
    let error = format!("{:#}", error.unwrap_err());
    assert_eq!(error, "no connection to the webhook's server");
}

#[test]
fn nothing_in_an_alert_gets_into_the_headers_of_the_mail() {
    let mail = text(Event::New).mail(ADMIN);
    let mail = String::from_utf8(mail).unwrap();
    let (head, _) = mail.split_once("\r\n\r\n").unwrap();
    assert!(mail.is_ascii());
    assert!(!head.contains("\r\nBcc"), "{head}");
    assert!(head.contains("Subject: [mail.example.com] New: Disk space"));
    assert!(head.contains("Auto-Submitted: auto-generated"));
    assert!(text(Event::New).body().contains("Full."));
    // Of what is over there is nothing more to say.
    assert!(!text(Event::Over).body().contains("Full."));
}

#[test]
fn the_state_is_only_known_while_somebody_looks() {
    let mut server = Server::new();
    assert_eq!(status(&server.db()).unwrap().exit_code(server.now), 3);
    server.looks(3, &disk(Outcome::Ok));
    let code = |server: &Server| status(&server.db()).unwrap().exit_code(server.now);
    assert_eq!(code(&server), 0);
    server.looks(3, &disk(Outcome::Warning));
    assert_eq!(code(&server), 1);
    server.looks(1, &disk(Outcome::Problem));
    assert_eq!(code(&server), 2);
    server.now += OUTDATED_AFTER;
    assert_eq!(code(&server), 3);
}
