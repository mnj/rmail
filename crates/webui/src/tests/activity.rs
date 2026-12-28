//! That everything an administrator does in the console is recorded.

use std::collections::BTreeSet;

use rmail_common::activity::{self, Filter, MAX_PAGE, Stored};
use serde_json::{Value, json};

use super::*;

const PEER: &str = "192.0.2.7:4711";

/// What cannot be done here, and who tests that it is recorded.
const ELSEWHERE: &[(&str, &str, &str)] = &[
    (
        "POST",
        "/api/services/restart",
        "takes the units of systemd",
    ),
    ("POST", "/api/backups/run", "takes the units of systemd"),
    ("POST", "/api/backups/restore", "the tests of backups"),
    (
        "POST",
        "/api/setup-guide/test-message",
        "tests/signed_mail.rs: keys are loaded once in a program",
    ),
    ("POST", "/api/setup", "setup_and_sign_ins_are_recorded"),
    ("POST", "/api/login", "setup_and_sign_ins_are_recorded"),
];

/// Requests without a sign-in that are no change by an administrator.
const NO_CHANGE: &[(&str, &str, &str)] = &[
    ("POST", "/api/logout", "ends a session, and nothing else"),
    (
        "POST",
        "/autodiscover/autodiscover.xml",
        "asked by mail programs",
    ),
    (
        "POST",
        "/Autodiscover/Autodiscover.xml",
        "asked by mail programs",
    ),
];

/// The endpoints that are no GET, from the source of the routers.
fn endpoints() -> BTreeSet<(String, String)> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![source.join("api.rs")];
    for file in fs::read_dir(source.join("api")).unwrap() {
        files.push(file.unwrap().path());
    }
    let mut found = BTreeSet::new();
    for file in files.iter().filter(|file| file.is_file()) {
        let text = fs::read_to_string(file).unwrap();
        let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
        for other in [".nest(", ".route_service(", ".nest_service("] {
            assert!(
                !code.contains(other),
                "{file:?} has {other}: look at it here"
            );
        }
        for route in code.split(".route(").skip(1) {
            let mut depth = 1;
            let end = route.find(|c| {
                depth += match c {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                depth == 0
            });
            let route = &route[..end.unwrap()];
            let mut parts = route.splitn(3, '"');
            assert_eq!(
                parts.next().unwrap().trim(),
                "",
                "a path that is no text: {route}"
            );
            let (path, handlers) = (parts.next().unwrap(), parts.next().unwrap());
            let words = handlers.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '('));
            for word in words.flat_map(|word| word.split_inclusive('(')) {
                match word {
                    "get(" | "head(" => {}
                    "post(" | "put(" | "patch(" | "delete(" => {
                        let method = word.trim_end_matches('(').to_uppercase();
                        found.insert((method, path.to_string()));
                    }
                    word if word.ends_with('(') && word != "(" => {
                        panic!("{path}: which methods has {word}?")
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(found.len() > 40, "{found:?}");
    found
}

fn request(method: &str, path: &str, body: &Value, cookie: &str) -> String {
    let extra = match cookie {
        "" => String::new(),
        cookie => format!("Cookie: {cookie}\r\n"),
    };
    let request = post(path, &body.to_string(), &extra);
    request.replacen("POST ", &format!("{method} "), 1)
}

fn recorded(state: &api::AdminState) -> Vec<Stored> {
    let db = state.db_path.as_ref().unwrap();
    activity::list(Path::new(db), &Filter::default(), None, MAX_PAGE)
        .unwrap()
        .entries
}

fn code(secret: &str) -> String {
    use rmail_common::two_factor::{base32_decode, code_at};
    let now = chrono_now();
    format!("{:06}", code_at(&base32_decode(secret).unwrap(), now / 30))
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A server, and what was asked of it.
struct Console {
    _dir: tempfile::TempDir,
    state: Arc<api::AdminState>,
    asked: BTreeSet<(String, String)>,
    cookie: String,
}

impl Console {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let state = checkup_state(dir.path());
        Self {
            _dir: dir,
            state,
            asked: BTreeSet::new(),
            cookie: String::new(),
        }
    }

    async fn send(&mut self, method: &str, path: &str, body: Value) -> String {
        let request = request(method, path, &body, &self.cookie);
        send_to_state(self.state.clone(), PEER, request).await
    }

    /// Ask for a change, which has to leave `action` with `result`.
    async fn change(
        &mut self,
        (method, path): (&str, &str),
        body: Value,
        (action, result): (&str, &str),
    ) -> Value {
        let last = recorded(&self.state).first().map_or(0, |entry| entry.id);
        let answer = self.send(method, path, body).await;
        let new: Vec<_> = recorded(&self.state)
            .into_iter()
            .filter(|entry| entry.id > last)
            .collect();
        let entry = new
            .iter()
            .find(|entry| entry.action == action && entry.result == result)
            .unwrap_or_else(|| panic!("{method} {path}: {answer}\n{new:#?}"));
        assert_eq!(entry.address.as_deref(), Some("192.0.2.7"));
        assert_eq!(entry.who, "admin");
        let via = if self.cookie.is_empty() {
            "script"
        } else {
            "console"
        };
        assert_eq!(entry.via, via);
        assert!(new.iter().all(|entry| entry.action != "other"), "{new:#?}");
        let route = match path.strip_prefix("/api/admin/app-passwords/") {
            Some(_) => "/api/admin/app-passwords/{id}",
            None => path,
        };
        self.asked.insert((method.to_string(), route.to_string()));
        let body = answer.split_once("\r\n\r\n").unwrap().1;
        serde_json::from_str(body).unwrap_or(Value::Null)
    }

    fn db(&self) -> PathBuf {
        self.state.db_path.clone().unwrap().into()
    }
}

/// A new endpoint has to be here, or among those that change nothing.
#[tokio::test]
async fn every_change_in_the_console_is_recorded() {
    let mut console = Console::new();
    let db = console.db();
    let done = |action| (action, "done");
    let (ann, bob) = ("alice@example.com", "bob@example.com");
    // Nothing here may ask a server of others.
    let mut conn = rmail_common::settings::open(&db).unwrap();
    let closed = json!("https://127.0.0.1:1/directory");
    let changes = [
        ("acme.ca".to_string(), json!("custom")),
        ("acme.directory_url".to_string(), closed),
    ]
    .into();
    rmail_common::settings::update(&mut conn, &changes).unwrap();

    let secret = "correct horse battery";
    let body = json!({"address": bob, "password": secret});
    console
        .change(("POST", "/api/accounts"), body, done("mailbox.create"))
        .await;
    let body = json!({"address": bob, "password": secret});
    console
        .change(("PATCH", "/api/accounts"), body, done("mailbox.password"))
        .await;
    let body = json!({"address": bob, "quota_mib": 5});
    console
        .change(("PATCH", "/api/accounts"), body, done("mailbox.quota"))
        .await;
    let body = json!({"address": bob, "kind": "room", "approver": ann});
    console
        .change(
            ("POST", "/api/accounts/resource"),
            body,
            done("mailbox.resource"),
        )
        .await;
    let key = rmail_common::two_factor::begin(&db, ann).unwrap();
    rmail_common::two_factor::confirm(&db, ann, &code(&key))
        .unwrap()
        .unwrap();
    let body = json!({ "address": ann });
    console
        .change(
            ("POST", "/api/accounts/two-factor-reset"),
            body,
            done("mailbox.two_factor"),
        )
        .await;
    let body = json!({"address": bob, "on": true});
    console
        .change(
            ("POST", "/api/accounts/legal-hold"),
            body,
            done("mailbox.legal_hold"),
        )
        .await;
    let body = json!({"address": bob, "on": false});
    console
        .change(
            ("POST", "/api/accounts/legal-hold"),
            body,
            done("mailbox.legal_hold"),
        )
        .await;

    let domain = "example.com";
    let body = json!({"domain": domain, "archive": ann});
    console
        .change(("PUT", "/api/journal"), body, done("domain.journal"))
        .await;
    let body = json!({"domain": domain, "trash_days": 3});
    console
        .change(("PUT", "/api/retention"), body, done("domain.retention"))
        .await;
    let body = json!({"domain": domain, "required": true});
    console
        .change(
            ("PUT", "/api/two-factor-policy"),
            body,
            done("domain.two_factor"),
        )
        .await;
    let body = json!({"domain": domain, "enabled": true, "freebusy_shared": true});
    console
        .change(
            ("PUT", "/api/directory-policy"),
            body,
            done("domain.directory"),
        )
        .await;
    let body = json!({"owner": ann, "mailbox_id": "none", "grantee": bob});
    console
        .change(
            ("DELETE", "/api/sharing"),
            body,
            ("mailbox.share", "failed"),
        )
        .await;
    let body = json!({"owner": ann, "collection_id": 1, "grantee": bob});
    console
        .change(
            ("DELETE", "/api/dav-sharing"),
            body,
            ("mailbox.share", "failed"),
        )
        .await;

    let body = json!({"address": "info@example.com", "targets": [ann]});
    console
        .change(
            ("POST", "/api/routing/alias"),
            body.clone(),
            done("alias.change"),
        )
        .await;
    console
        .change(("DELETE", "/api/routing/alias"), body, done("alias.change"))
        .await;
    let body = json!({"domain": domain, "target": ann});
    console
        .change(
            ("POST", "/api/routing/catchall"),
            body.clone(),
            done("catch_all.change"),
        )
        .await;
    console
        .change(
            ("DELETE", "/api/routing/catchall"),
            body,
            done("catch_all.change"),
        )
        .await;
    let body = json!({
        "domain": "example.net", "action": "relay", "host": "relay.example.net", "port": 587,
        "username": "ann", "password": secret,
    });
    console
        .change(
            ("POST", "/api/routing/transport"),
            body,
            done("route.change"),
        )
        .await;
    let body = json!({"domain": "example.net"});
    console
        .change(
            ("DELETE", "/api/routing/transport"),
            body,
            done("route.change"),
        )
        .await;

    let body = json!({"changes": {"alerts.webhook_url": format!("https://example.com/{secret}")}});
    console
        .change(("PUT", "/api/settings"), body, done("setting.change"))
        .await;
    let body = json!({"changes": {"alerts.webhook_url": null}});
    console
        .change(("PUT", "/api/settings"), body, done("setting.change"))
        .await;
    console
        .change(
            ("DELETE", "/api/feedback"),
            json!({"id": 1}),
            ("complaint.delete", "failed"),
        )
        .await;
    let body = json!({"domain": domain, "selector": "s1", "algorithm": "ed25519"});
    console
        .change(("POST", "/api/dkim"), body.clone(), done("domain.dkim_key"))
        .await;
    // Only RSA will do for that.
    console
        .change(
            ("PUT", "/api/dkim/arc"),
            body.clone(),
            ("domain.arc_key", "failed"),
        )
        .await;
    console
        .change(("DELETE", "/api/dkim"), body, done("domain.dkim_key"))
        .await;

    checkup_as_doctor(&console.state).await;
    let id = json!({"id": "sending_limits"});
    for path in ["/api/checkup/dismiss", "/api/checkup/restore"] {
        console
            .change(("POST", path), id.clone(), done("advice.change"))
            .await;
    }
    let body = json!({"id": "sending_limits", "dismissed": true});
    console
        .change(
            ("POST", "/api/setup-guide/dismiss"),
            body,
            done("advice.change"),
        )
        .await;
    let body = json!({"step": "backup", "skipped": true});
    console
        .change(("POST", "/api/setup-guide/skip"), body, done("guide.step"))
        .await;
    let body = json!({"away": true});
    console
        .change(
            ("POST", "/api/setup-guide/put-away"),
            body,
            done("guide.put_away"),
        )
        .await;
    let body = json!({"domain": domain, "mailbox": ann});
    console
        .change(
            ("POST", "/api/setup-guide/role-addresses"),
            body,
            done("alias.roles"),
        )
        .await;
    let revision = |console: &Console| {
        let conn = rmail_common::settings::open(console.db()).unwrap();
        rmail_common::settings::revision(&conn).unwrap()
    };
    let body = json!({
        "step": "name", "revision": revision(&console),
        "changes": {"global.hostname": "mx.example.com"},
    });
    console
        .change(
            ("POST", "/api/setup-guide/settings"),
            body,
            done("setting.change"),
        )
        .await;
    let body = json!({"step": "name"});
    console
        .change(
            ("POST", "/api/setup-guide/undo"),
            body,
            done("setting.change"),
        )
        .await;
    let body = json!({"preset": "webmail", "revision": revision(&console)});
    console
        .change(
            ("POST", "/api/setup-guide/preset"),
            body,
            done("setting.change"),
        )
        .await;

    let body = json!({"dry_run": true});
    console
        .change(
            ("POST", "/api/certificates/issue"),
            body,
            ("certificate.test", "started"),
        )
        .await;
    console
        .change(
            ("POST", "/api/alerts/test"),
            json!({}),
            ("alert.test", "failed"),
        )
        .await;
    let body = json!({"file": "a.gguf", "url": "https://127.0.0.1:1/a.gguf", "kind": "embedding"});
    console
        .change(
            ("POST", "/api/organization/download"),
            body,
            ("model.download", "started"),
        )
        .await;
    let body = json!({"file": "b.gguf"});
    console
        .change(
            ("POST", "/api/organization/delete"),
            body,
            ("model.delete", "failed"),
        )
        .await;
    let body = json!({"enabled": true});
    console
        .change(
            ("POST", "/api/organization/activate"),
            body,
            done("setting.change"),
        )
        .await;
    let queued = rmail_common::outbound::queue_outbound(
        &console.state.mail_root,
        "someone@example.net",
        format!("Subject: {secret}\r\n\r\n{secret}\r\n").as_bytes(),
        None,
    )
    .unwrap();
    let name = queued.file_name().unwrap().to_str().unwrap();
    let body = json!({"action": "delete", "spool": "queue", "names": [name]});
    console
        .change(("POST", "/api/queue/action"), body, done("message.delete"))
        .await;
    assert_eq!(
        recorded(&console.state)[0].details[0].after.as_deref(),
        Some(name)
    );
    let body = json!({ "address": bob });
    console
        .change(("DELETE", "/api/accounts"), body, done("mailbox.delete"))
        .await;

    // What takes a session.
    let login = json!({"username": "admin", "password": "test"});
    console.cookie = cookie_from(&console.send("POST", "/api/login", login).await);
    let body = json!({"name": "Prometheus", "password": "test"});
    let path = "/api/admin/app-passwords";
    let made = console
        .change(("POST", path), body, done("administrator.app_password"))
        .await;
    let app_password = made["password"].as_str().unwrap().to_string();
    let one = format!("{path}/{}", made["app_password"]["id"]);
    console
        .change(
            ("DELETE", &one),
            json!({}),
            done("administrator.app_password"),
        )
        .await;
    let body = json!({"password": "test"});
    let started = console
        .send("POST", "/api/admin/two-factor/start", body)
        .await;
    let key = json_body(&started)["secret"].as_str().unwrap().to_string();
    let path = "/api/admin/two-factor/confirm";
    let request = request("POST", path, &json!({"code": code(&key)}), &console.cookie);
    let answer = send_to_state(console.state.clone(), PEER, request).await;
    console.asked.insert(("POST".into(), path.into()));
    assert_eq!(
        recorded(&console.state)[0].action,
        "administrator.two_factor"
    );
    console.cookie = cookie_from(&answer);
    let recovery = json_body(&answer)["recovery_codes"][0].clone();
    let body = json!({"password": "test", "code": recovery});
    let path = "/api/admin/two-factor/recovery-codes";
    let codes = console
        .change(("POST", path), body, done("administrator.recovery_codes"))
        .await;
    let recovery = codes["recovery_codes"][0].as_str().unwrap().to_string();
    let body = json!({"password": "test", "code": recovery});
    let path = "/api/admin/two-factor/disable";
    console
        .change(("POST", path), body, done("administrator.two_factor"))
        .await;
    let login = json!({"username": "admin", "password": "test"});
    console.cookie = String::new();
    console.cookie = cookie_from(&console.send("POST", "/api/login", login).await);
    let new = "another horse battery";
    let body = json!({"username": "admin", "current_password": "test", "new_password": new});
    console
        .change(
            ("POST", "/api/admin/credentials"),
            body,
            done("administrator.password"),
        )
        .await;

    // None of what went through here is in the record. Which one it is has to
    // do: a secret does not belong into the log of a test either.
    let all = format!("{:?}", recorded(&console.state));
    let hidden = [secret, new, &*app_password, &*key, &*recovery];
    let shown = hidden.iter().position(|hidden| all.contains(hidden));
    assert_eq!(shown, None);

    let listed = |table: &[(&str, &str, &str)]| -> BTreeSet<_> {
        let pairs = table.iter();
        pairs
            .map(|(method, path, _)| (method.to_string(), path.to_string()))
            .collect()
    };
    let unrecorded: Vec<_> = api::activity_log::UNRECORDED
        .iter()
        .map(|(method, path, why)| (method.as_str(), *path, *why))
        .collect();
    let mut known = console.asked;
    for table in [ELSEWHERE, NO_CHANGE, &unrecorded] {
        known.extend(listed(table));
    }
    let all = endpoints();
    let new: Vec<_> = all.difference(&known).collect();
    assert!(
        new.is_empty(),
        "record what these change with rmail_common::activity, and try them above: {new:?}"
    );
    let gone: Vec<_> = known.difference(&all).collect();
    assert!(gone.is_empty(), "these are no endpoints: {gone:?}");
}

#[tokio::test]
async fn setup_and_sign_ins_are_recorded() {
    let td = tempdir().unwrap();
    let mut state = checkup_state(td.path());
    Arc::get_mut(&mut state).unwrap().file_admin = None;
    let db = PathBuf::from(state.db_path.clone().unwrap());
    let mut conn = rmail_common::settings::open(&db).unwrap();
    rmail_common::admin_setup::start(&mut conn).unwrap();
    let setup_code = rmail_common::admin_setup::code(&conn).unwrap().unwrap();
    let send = async |path: &str, body: Value, peer: &str| {
        send_to_state(state.clone(), peer, post(path, &body.to_string(), "")).await
    };
    let (typed, password) = ("typed-into-the-wrong-field", "correct horse battery");
    let body = json!({"code": "wrong", "username": typed, "password": password});
    let refused = send("/api/setup", body, PEER).await;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    let body = json!({"code": setup_code, "username": "root", "password": password});
    let made = send("/api/setup", body, PEER).await;
    assert!(made.starts_with("HTTP/1.1 200"), "{made}");
    for _ in 0..3 {
        let body = json!({"username": typed, "password": typed});
        send("/api/login", body, "192.0.2.8:1").await;
    }
    let body = json!({"username": "root", "password": password});
    let signed_in = send("/api/login", body, "[::ffff:192.0.2.9]:1").await;
    assert!(signed_in.starts_with("HTTP/1.1 200"), "{signed_in}");

    let entries = recorded(&state);
    let told: Vec<_> = entries
        .iter()
        .rev()
        .map(|it| {
            (
                &*it.action,
                &*it.who,
                it.address.as_deref().unwrap(),
                it.times,
            )
        })
        .collect();
    assert_eq!(
        told,
        [
            ("sign_in.setup_code_failed", "", "192.0.2.7", 1),
            ("administrator.create", "root", "192.0.2.7", 1),
            ("sign_in.failed", "", "192.0.2.8", 3),
            ("sign_in.done", "root", "192.0.2.9", 1),
        ]
    );
    let all = format!("{entries:?}");
    for hidden in [typed, password, &setup_code] {
        assert!(!all.contains(hidden), "{all}");
    }

    // A program signs in with each request, and gets one entry a day.
    let pair = format!("root:{password}");
    let basic = base64::Engine::encode(&base64::prelude::BASE64_STANDARD, pair);
    for _ in 0..3 {
        let get = format!("GET /api/session HTTP/1.1\r\nAuthorization: Basic {basic}\r\n\r\n");
        send_to_state(state.clone(), PEER, get).await;
        let get = format!("GET /api/activity HTTP/1.1\r\nAuthorization: Basic {basic}\r\n\r\n");
        let answer = send_to_state(state.clone(), PEER, get).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
    let entries = recorded(&state);
    assert_eq!(entries.len(), 5, "{entries:#?}");
    assert_eq!(
        (&*entries[0].action, &*entries[0].via),
        ("sign_in.done", "script")
    );
}

/// Changes by the server itself, or that cannot be recorded, go on.
#[tokio::test]
async fn a_full_record_stops_no_sign_in_and_no_change() {
    let mut console = Console::new();
    rusqlite_execute(
        &console.db(),
        "CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY);",
    );
    let body = json!({"address": "bob@example.com", "password": "correct horse battery"});
    let answer = console.send("POST", "/api/accounts", body).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

fn rusqlite_execute(db: &Path, sql: &str) {
    rmail_common::settings::open(db)
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

#[tokio::test]
async fn the_page_finds_and_exports_entries_and_changes_none() {
    let console = Console::new();
    let db = console.db();
    {
        let _acting = activity::act_as(activity::Actor::new(
            "=1+1",
            activity::Via::CommandLine,
            None,
        ));
        for number in 0..1100 {
            let address = format!("user{number}@example.com");
            activity::record(&db, activity::entries::mailbox_delete(&address));
        }
        activity::record(&db, activity::entries::domain_retention("example.org"));
    }
    let get = async |path: &str| {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        send_to_state(console.state.clone(), PEER, request).await
    };
    let page = json_body(&get("/api/activity?domain=example.com&limit=20").await);
    assert_eq!(page["entries"].as_array().unwrap().len(), 20);
    assert_eq!(page["entries"][0]["object"], "user1099@example.com");
    assert_eq!(page["people"], json!(["=1+1", "admin"]));
    assert_eq!(page["kept"]["days"], 365);
    let next = page["next"].as_i64().unwrap();
    let page = json_body(&get(&format!("/api/activity?domain=example.com&before={next}")).await);
    assert_eq!(page["entries"][0]["object"], "user1079@example.com");
    assert_eq!(page["people"], Value::Null);
    let page = json_body(&get("/api/activity?object=user7%40example.com&kind=mailbox").await);
    assert_eq!(page["entries"].as_array().unwrap().len(), 1);
    for wrong in ["?kind=nonsense", "?from=yesterday"] {
        let answer = get(&format!("/api/activity{wrong}")).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    }
    let answer = get("/api/activity/export?format=xlsx").await;
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");

    // More than one page of the database.
    let file = body_of(&get("/api/activity/export?format=json&kind=mailbox").await);
    let entries: Vec<Value> = serde_json::from_str(&file).unwrap();
    assert_eq!(entries.len(), 1100);
    let file = body_of(&get("/api/activity/export?format=json&q=nothing").await);
    assert_eq!(serde_json::from_str::<Vec<Value>>(&file).unwrap().len(), 0);
    let file = body_of(&get("/api/activity/export?format=csv&kind=mailbox").await);
    assert_eq!(file.lines().count(), 1101);
    assert!(file.lines().nth(1).unwrap().contains(",\"'=1+1\","));

    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        for path in ["/api/activity", "/api/activity/1", "/api/activity/export"] {
            let answer = request(method, path, &json!({}), "");
            let answer = send_to_state(console.state.clone(), PEER, answer).await;
            assert!(
                answer.starts_with("HTTP/1.1 40"),
                "{method} {path}: {answer}"
            );
        }
    }
    let td = tempdir().unwrap();
    let mut state = checkup_state(td.path());
    Arc::get_mut(&mut state).unwrap().file_admin = Some(("root".into(), "plain:x".into()));
    for path in ["/api/activity", "/api/activity/export?format=csv"] {
        let get = format!("GET {path} HTTP/1.1\r\n\r\n");
        let answer = send_to_state(state.clone(), PEER, get).await;
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
    }
}

/// The body of an answer, put together again if it came in chunks.
fn body_of(answer: &str) -> String {
    let (head, mut rest) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    if !head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return rest.to_string();
    }
    let mut body = String::new();
    while let Some((size, more)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size, 16).unwrap();
        if size == 0 {
            break;
        }
        body.push_str(&more[..size]);
        rest = &more[size + 2..];
    }
    body
}
