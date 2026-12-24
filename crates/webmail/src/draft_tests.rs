//! How a draft is to be protected: kept with it whatever happens to it, never
//! sent along, and nothing goes out that is not protected like that.

use std::sync::Arc;
use std::time::Duration;

use rmail_common::{draft_protection, imap_state, maildir};
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::api::AppState;
use crate::api::tests::{TestResponse, route};
use crate::busy_tests::{Mailbox, hold_all, hold_writes, without_log};
use crate::eas::wbxml::{self, Element};

const D: &str = "example.test";
const L: &str = "user";

/// What the browser makes of a message; nobody here opens it.
const ENCRYPTED: &str = "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--b\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nAAAA\r\n-----END PGP MESSAGE-----\r\n\r\n--b--\r\n";
const SIGNED: &str = "Content-Type: multipart/signed; micalg=pgp-sha512; protocol=\"application/pgp-signature\"; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello.\r\n\r\n--b\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\nAAAA\r\n-----END PGP SIGNATURE-----\r\n\r\n--b--\r\n";

type Received = UnboundedReceiver<(Vec<String>, String)>;

async fn sending() -> (Mailbox, Received) {
    let mut mailbox = Mailbox::new();
    let root = mailbox.state.mail_root.clone();
    let (address, received) = crate::jmap::tests::fake_submission(root).await;
    Arc::get_mut(&mut mailbox.state).unwrap().submission = Some(address);
    (mailbox, received)
}

fn parse(answer: &TestResponse) -> Value {
    let body = String::from_utf8_lossy(&answer.body);
    assert_eq!(answer.status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

impl Mailbox {
    fn state(&self) -> &AppState {
        &self.state
    }

    async fn ask(&self, method: &str, path: &str, body: Value) -> TestResponse {
        route(self.api(method, path, body), &self.state).await
    }

    /// Save a draft that is to be protected like that. Returns its UID.
    async fn save(&self, subject: &str, protection: Value, replaces: Option<u64>) -> u64 {
        let draft = json!({
            "to": ["bob@b.test"], "bcc": ["hidden@b.test"], "subject": subject, "text": "Hello.",
            "attachments": [{"filename": "r.txt", "content_type": "text/plain", "data": "cmVwb3J0"}],
            "protection": protection, "draft_uid": replaces,
        });
        let saved = parse(&self.ask("POST", "/api/drafts", draft).await);
        saved["uid"].as_u64().unwrap()
    }

    /// Store a draft as other programs do.
    fn store(&self, headers: &str) -> u64 {
        let draft = format!("From: user@example.test\r\n{headers}\r\nHello, changed.\r\n");
        let flags = vec!["\\Draft".to_string()];
        let root = &self.state().mail_root;
        imap_state::append_message(root, D, L, "Drafts", draft.as_bytes(), flags)
            .unwrap()
            .1
    }

    fn remove(&self, uid: u64) {
        let root = &self.state().mail_root;
        imap_state::delete_message_by_uid(root, D, L, "Drafts", uid).unwrap();
    }

    /// What is kept in place of a draft that says nothing.
    fn sql(&self, sql: &str) {
        let conn = rusqlite::Connection::open(self.index()).unwrap();
        conn.busy_timeout(Duration::from_secs(20)).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    fn kept(&self) -> i64 {
        let conn = rusqlite::Connection::open(self.index()).unwrap();
        conn.query_row("SELECT COUNT(*) FROM draft_choices", [], |row| row.get(0))
            .unwrap()
    }

    /// What is found out about a draft is kept in the background.
    async fn settled(&self, uid: u64) {
        for _ in 0..200 {
            let conn = rusqlite::Connection::open(self.index()).unwrap();
            let sql = "SELECT EXISTS (SELECT 1 FROM draft_choices WHERE uid = ?1 AND asked = 1)";
            if conn
                .query_row(sql, [uid as i64], |row| row.get(0))
                .unwrap_or(false)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{uid} is not settled");
    }

    /// The messages in a folder, by UID.
    fn all(&self, folder: &str) -> Vec<(u64, Vec<u8>)> {
        let root = &self.state().mail_root;
        let (_, messages) = imap_state::load_folder(root, D, L, folder).unwrap();
        let read = |path: &_| maildir::read_message_file(path).unwrap();
        messages.iter().map(|m| (m.uid, read(&m.path))).collect()
    }

    /// What the browser is told of a draft.
    async fn open(&self, uid: u64) -> Value {
        let path = format!("/api/folders/Drafts/messages/{uid}");
        parse(&self.ask("GET", &path, Value::Null).await)
    }

    async fn protection(&self, uid: u64) -> Value {
        self.open(uid).await["draft_protection"].clone()
    }

    /// Wait for what goes on in the background.
    async fn until(&self, drafts: usize, sent: usize) {
        let now = || (self.all("Drafts").len(), self.all("Sent").len());
        for _ in 0..100 {
            if now() == (drafts, sent) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(now(), (drafts, sent), "drafts and sent");
    }
}

fn says(security: &str, technology: Option<&str>, changed_elsewhere: bool) -> Value {
    json!({ "security": security, "technology": technology, "changed_elsewhere": changed_elsewhere })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_keeps_how_it_is_to_be_protected() {
    let mailbox = Mailbox::new();
    let mut last = None;
    for security in ["none", "sign", "encrypt", "sign-encrypt"] {
        for technology in [None, Some("pgp"), Some("smime")] {
            let chosen = json!({ "security": security, "technology": technology });
            let uid = mailbox.save("Boats", chosen, last).await;
            let opened = mailbox.open(uid).await;
            assert_eq!(
                opened["draft_protection"],
                says(security, technology, false)
            );
            // And everything else is there as before.
            assert_eq!(opened["bcc"], "hidden@b.test");
            assert_eq!(opened["attachments"][0]["filename"], "r.txt");
            assert_eq!(opened["text_body"].as_str().unwrap().trim(), "Hello.");
            last = Some(uid);
        }
    }
    assert_eq!(
        mailbox.all("Drafts").len(),
        1,
        "each replaced the one before"
    );
    // What is not known is asked, not taken for nothing.
    for unclear in [
        json!({ "security": "ask" }),
        json!({}),
        json!({ "security": "encrypt", "technology": "age" }),
        json!({ "security": "encrypt\r\nBcc: a@b.test" }),
    ] {
        let uid = mailbox.save("Boats", unclear, None).await;
        assert_eq!(mailbox.protection(uid).await, says("ask", None, false));
    }
    // Those of before, and of other programs, say nothing.
    let mailbox = Mailbox::new();
    mailbox.save("Boats", Value::Null, None).await;
    let uid = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(uid).await, Value::Null);
    for (_, draft) in mailbox.all("Drafts") {
        assert_eq!(draft_protection::noted(&draft), None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_program_that_changes_a_draft_does_not_lose_it() {
    let encrypt = || json!({ "security": "encrypt", "technology": "pgp" });
    let kept = says("encrypt", Some("pgp"), true);
    let changed = [
        ("Subject: Boats\r\n", &kept),
        (
            "To: x@b.test, Bob <BOB@b.test>\r\nSubject: Ships\r\n",
            &kept,
        ),
        // Nothing is left to know it by.
        ("Subject: Ships\r\n", &says("ask", None, true)),
        // It says something itself.
        (
            "Subject: Boats\r\nX-Rmail-Draft-Protection: sign\r\n",
            &says("sign", None, false),
        ),
    ];
    for (headers, wanted) in changed {
        let mailbox = Mailbox::new();
        let old = mailbox.save("Boats", encrypt(), None).await;
        let new = mailbox.store(headers);
        if !headers.contains("X-Rmail") {
            // As long as the first is there this is another draft.
            assert_eq!(mailbox.protection(new).await, Value::Null, "{headers}");
        }
        mailbox.remove(old);
        assert_eq!(mailbox.protection(new).await, *wanted, "{headers}");
        // Changed again, while the first is long gone.
        let newer = mailbox.store(headers);
        mailbox.remove(new);
        assert_eq!(mailbox.protection(newer).await, *wanted, "{headers}");
    }
    // It comes from the one that was gone when it was found out, not from another.
    let mailbox = Mailbox::new();
    let one = mailbox.save("Boats", encrypt(), None).await;
    let two = mailbox
        .save("Boats", json!({ "security": "sign" }), None)
        .await;
    let new = mailbox.store("Subject: Boats\r\n");
    mailbox.remove(one);
    assert_eq!(mailbox.protection(new).await, kept);
    mailbox.settled(new).await;
    mailbox.remove(two);
    assert_eq!(mailbox.protection(new).await, kept);
    // Two of them that differ.
    let mailbox = Mailbox::new();
    let one = mailbox.save("Boats", encrypt(), None).await;
    let two = mailbox
        .save("Boats", json!({ "security": "sign" }), None)
        .await;
    let new = mailbox.store("Subject: Boats\r\n");
    mailbox.remove(one);
    mailbox.remove(two);
    assert_eq!(mailbox.protection(new).await, says("ask", None, true));
    // Once its author has decided, and after deleting one, that is over.
    let saved = mailbox
        .save("Boats", json!({ "security": "none" }), Some(new))
        .await;
    assert_eq!(mailbox.protection(saved).await, says("none", None, false));
    let another = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(another).await, Value::Null);
    let deleted = mailbox.save("Boats", encrypt(), None).await;
    let bulk = json!({ "action": "delete", "uids": [deleted] });
    let answer = mailbox
        .ask("POST", "/api/folders/Drafts/messages/bulk", bulk)
        .await;
    assert!(answer.status < 300, "{}", answer.status);
    let another = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(another).await, Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_leaves_as_chosen_and_without_saying_so() {
    let (mailbox, mut received) = sending().await;
    let state = &mailbox.state;
    let jmap = |calls: Value| {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
                "urn:ietf:params:jmap:submission"],
            "methodCalls": calls,
        });
        let body = body.to_string().into_bytes();
        route(
            mailbox.app("POST", "/jmap/api/", "application/json", body),
            state,
        )
    };
    let identities = parse(&jmap(json!([["Identity/get", {}, "0"]])).await);
    let identity = identities["methodResponses"][0][1]["list"][0]["id"].clone();
    let app = async |draft: &[u8]| {
        let (root, drafts) = (&state.mail_root, ["Drafts".to_string()]);
        let email = imap_state::append_email(root, D, L, &drafts, draft, &[], None).unwrap();
        let answer = parse(
            &jmap(json!([["EmailSubmission/set", {"create": {"s": {
                "identityId": identity, "emailId": email,
            }}}, "0"]]))
            .await,
        );
        answer["methodResponses"][0][1].clone()
    };
    let phone = async |id: &str, draft: &[u8]| {
        let mail = Element::new("ComposeMail:SendMail")
            .with(Element::text("ComposeMail:ClientId", id))
            .with(Element::new("ComposeMail:SaveInSentItems"))
            .with(Element {
                opaque: Some(draft.to_vec()),
                ..Element::new("ComposeMail:MIME")
            });
        let answer = route(mailbox.phone("SendMail", &mail), state).await;
        assert_eq!(answer.status, 200);
        (!answer.body.is_empty())
            .then(|| {
                wbxml::decode(&answer.body)
                    .unwrap()
                    .value("ComposeMail:Status")
            })
            .flatten()
    };
    let draft = |value: &str, entity: &str| {
        format!(
            "From: user@example.test\r\nTo: bob@b.test\r\nX-Rmail-Draft-Protection: {value}\r\n{entity}"
        )
    };
    let plain = "Content-Type: text/plain\r\n\r\nHello.\r\n";
    for (value, entity) in [
        ("encrypt; pgp", plain),
        ("sign", plain),
        ("encrypt; pgp", SIGNED),
        ("later", plain),
    ] {
        let draft = draft(value, entity);
        let refused = app(draft.as_bytes()).await;
        assert_eq!(
            refused["notCreated"]["s"]["type"], "forbiddenToSend",
            "{value}: {refused}"
        );
        // The same one can be tried again.
        for _ in 0..2 {
            assert_eq!(
                phone(value, draft.as_bytes()).await.as_deref(),
                Some("120"),
                "{value}"
            );
        }
    }
    let protection = json!({ "security": "encrypt", "technology": "pgp" });
    let uid = mailbox.save("Boats", protection.clone(), None).await;
    for (security, entity) in [
        ("encrypt", None),
        ("encrypt", Some(SIGNED)),
        ("sign", None),
        ("ask", Some(plain)),
        ("ask", None),
        ("ask", Some(ENCRYPTED)),
    ] {
        let message = json!({
            "to": ["bob@b.test"], "subject": "Boats", "text": "Hello.", "entity": entity,
            "protection": { "security": security }, "draft_uid": uid,
        });
        let refused = mailbox.ask("POST", "/api/send", message).await;
        assert_eq!(refused.status, 422, "{security}");
    }
    assert!(received.try_recv().is_err(), "sent");
    assert_eq!(mailbox.all("Sent").len(), 0);
    assert_eq!(
        mailbox.protection(uid).await,
        says("encrypt", Some("pgp"), false)
    );

    for (n, (value, entity)) in [
        ("none", plain),
        ("sign", SIGNED),
        ("encrypt; pgp", ENCRYPTED),
    ]
    .into_iter()
    .enumerate()
    {
        let draft = draft(value, entity);
        let sent = app(draft.as_bytes()).await;
        assert!(sent["created"]["s"]["id"].is_string(), "{sent}");
        assert_eq!(phone(&n.to_string(), draft.as_bytes()).await, None);
        for _ in 0..2 {
            let (_, data) = received.recv().await.unwrap();
            assert!(!data.contains("X-Rmail-Draft"), "{data}");
        }
    }
    let message = json!({
        "to": ["bob@b.test"], "subject": "Boats", "text": "Hello.", "entity": ENCRYPTED,
        "protection": protection, "draft_uid": uid,
    });
    let sent = parse(&mailbox.ask("POST", "/api/send", message).await);
    assert_eq!(
        (
            &sent["saved_copy"],
            &sent["draft_left"],
            &sent["tidied_later"]
        ),
        (&json!(true), &json!(false), &json!(false))
    );
    let (_, data) = received.recv().await.unwrap();
    assert!(
        !data.contains("X-Rmail-Draft") && !data.contains("Hello."),
        "{data}"
    );
    assert!(mailbox.all("Drafts").iter().all(|(one, _)| *one != uid));
    // Three from the phone and this one.
    let copies = mailbox.all("Sent");
    assert_eq!(copies.len(), 4);
    for (_, copy) in copies {
        assert_eq!(draft_protection::noted(&copy), None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_is_taken_back_is_to_be_protected_as_before() {
    let (mailbox, mut received) = sending().await;
    for (protection, entity, wanted) in [
        (
            json!({ "security": "sign-encrypt", "technology": "smime" }),
            Some(ENCRYPTED),
            says("sign-encrypt", Some("smime"), false),
        ),
        (
            json!({ "security": "sign", "technology": "pgp" }),
            Some(SIGNED),
            says("sign", Some("pgp"), false),
        ),
        (
            json!({ "security": "none" }),
            None,
            says("none", None, false),
        ),
        (Value::Null, None, Value::Null),
    ] {
        let uid = mailbox.save("Boats", protection.clone(), None).await;
        let message = json!({
            "to": ["bob@b.test"], "bcc": ["hidden@b.test"], "subject": "Boats", "text": "Hello.",
            "entity": entity, "protection": protection, "draft_uid": uid, "delay": 30,
        });
        let sent = parse(&mailbox.ask("POST", "/api/send", message).await);
        assert_eq!(mailbox.all("Drafts").len(), 0);
        assert_eq!(draft_protection::noted(&mailbox.all("Sent")[0].1), None);
        let id = sent["scheduled"]["id"].as_str().unwrap();
        let path = format!("/api/scheduled/{id}/cancel");
        let back = parse(&mailbox.ask("POST", &path, Value::Null).await);
        assert_eq!(mailbox.all("Sent").len(), 0);
        let uid = back["uid"].as_u64().unwrap();
        let opened = mailbox.open(uid).await;
        assert_eq!(opened["draft_protection"], wanted);
        assert_eq!(opened["bcc"], "hidden@b.test");
        mailbox.remove(uid);
        // The next is not taken for this one.
        mailbox.sql("DELETE FROM draft_choices");
    }
    assert!(received.try_recv().is_err(), "sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_readable_draft_does_not_stay_behind_in_a_busy_mailbox() {
    let (mailbox, mut received) = sending().await;
    let protection = json!({ "security": "encrypt", "technology": "pgp" });
    let message = |uid: u64, delay: Option<u32>| {
        json!({
            "to": ["bob@b.test"], "bcc": ["hidden@b.test"], "subject": "Boats", "text": "Hello.",
            "entity": ENCRYPTED, "protection": protection, "draft_uid": uid, "delay": delay,
        })
    };
    let uid = mailbox.save("Boats", protection.clone(), None).await;
    let held = hold_writes(&mailbox.index());
    let sent = parse(&mailbox.ask("POST", "/api/send", message(uid, None)).await);
    assert_eq!(
        (
            &sent["saved_copy"],
            &sent["draft_left"],
            &sent["tidied_later"]
        ),
        (&json!(false), &json!(true), &json!(true))
    );
    received.recv().await.unwrap();
    drop(held);
    mailbox.until(0, 1).await;

    // One that is taken back meanwhile is a draft again, once, with its Bcc.
    let uid = mailbox.save("Boats", protection.clone(), None).await;
    let held = hold_writes(&mailbox.index());
    let sent = parse(
        &mailbox
            .ask("POST", "/api/send", message(uid, Some(30)))
            .await,
    );
    assert_eq!(sent["tidied_later"], true);
    drop(held);
    let id = sent["scheduled"]["id"].as_str().unwrap();
    let path = format!("/api/scheduled/{id}/cancel");
    let back = parse(&mailbox.ask("POST", &path, Value::Null).await);
    let uid = back["uid"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    mailbox.until(1, 1).await;
    let opened = mailbox.open(uid).await;
    assert_eq!(opened["bcc"], "hidden@b.test");
    assert_eq!(
        opened["draft_protection"],
        says("encrypt", Some("pgp"), false)
    );
    assert!(received.try_recv().is_err(), "sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_mailbox_does_not_say_that_nothing_was_chosen() {
    let mailbox = Mailbox::new();
    let protection = json!({ "security": "encrypt", "technology": "pgp" });
    let old = mailbox.save("Boats", protection, None).await;
    let new = mailbox.store("Subject: Boats\r\n");
    mailbox.remove(old);
    without_log(&mailbox.index());
    let held = hold_all(&mailbox.index());
    let path = format!("/api/folders/Drafts/messages/{new}");
    let answer = mailbox.ask("GET", &path, Value::Null).await;
    if answer.status != 503 {
        assert_eq!(parse(&answer)["draft_protection"]["security"], "ask");
    }
    drop(held);
    assert_eq!(
        mailbox.protection(new).await,
        says("encrypt", Some("pgp"), true)
    );
}

/// A message to Bob as the browser sends it, with more fields.
fn to_bob(more: Value) -> Value {
    let mut message = json!({ "to": ["bob@b.test"], "subject": "Boats", "text": "Hello." });
    let fields = message.as_object_mut().unwrap();
    fields.extend(more.as_object().unwrap().clone());
    message
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_of_yesterday_does_not_send_a_draft_as_it_is() {
    let (mailbox, mut received) = sending().await;
    let refused = async |uid: u64| {
        for more in [
            json!({}),
            json!({ "delay": 30 }),
            json!({ "send_at": chrono::Utc::now().timestamp() + 600 }),
        ] {
            let mut message = to_bob(more);
            message["draft_uid"] = uid.into();
            let answer = mailbox.ask("POST", "/api/send", message).await;
            let said = String::from_utf8_lossy(&answer.body).into_owned();
            assert_eq!(answer.status, 422, "{said}");
            assert!(said.contains("load the page again"), "{said}");
        }
        let scheduled = parse(&mailbox.ask("GET", "/api/scheduled", Value::Null).await);
        assert_eq!(scheduled, json!([]));
    };
    for (security, entity) in [
        ("encrypt", ENCRYPTED),
        ("sign-encrypt", ENCRYPTED),
        ("sign", SIGNED),
        ("ask", ENCRYPTED),
    ] {
        let uid = mailbox
            .save("Boats", json!({ "security": security }), None)
            .await;
        refused(uid).await;
        assert!(mailbox.all("Drafts").iter().any(|(one, _)| *one == uid));
        // Saved by that page it stays what it was.
        let draft = to_bob(json!({ "draft_uid": uid }));
        let saved = parse(&mailbox.ask("POST", "/api/drafts", draft).await);
        let saved = saved["uid"].as_u64().unwrap();
        assert_eq!(mailbox.protection(saved).await, says(security, None, false));
        refused(saved).await;
        // With the one that is gone it goes by the one that came after it.
        refused(uid).await;
        let draft = to_bob(json!({ "draft_uid": uid }));
        let again = parse(&mailbox.ask("POST", "/api/drafts", draft).await);
        let again = again["uid"].as_u64().unwrap();
        assert_eq!(mailbox.protection(again).await, says(security, None, false));
        mailbox.remove(saved);
        // The page could sign and encrypt.
        let sent = to_bob(json!({ "draft_uid": again, "entity": entity }));
        parse(&mailbox.ask("POST", "/api/send", sent).await);
        assert!(received.recv().await.unwrap().1.contains("AAAA"));
        assert_eq!(mailbox.all("Drafts").len(), 0);
        mailbox.sql("DELETE FROM draft_choices");
    }
    // One that another program wrote anew, and one that cannot be known.
    let old = mailbox
        .save("Boats", json!({ "security": "encrypt" }), None)
        .await;
    let new = mailbox.store("Subject: Boats\r\n");
    mailbox.remove(old);
    refused(new).await;
    mailbox.sql("DROP TABLE draft_choices; CREATE TABLE draft_choices (other)");
    assert_eq!(mailbox.protection(new).await, says("ask", None, true));
    refused(new).await;
    refused(new + 100).await;
    mailbox.sql("DROP TABLE draft_choices");
    refused(new + 100).await;
    // Another draft that has the number now does not speak for it.
    let other = mailbox
        .save("Boats", json!({ "security": "none" }), None)
        .await;
    let message = to_bob(json!({ "draft_uid": other, "draft_uidvalidity": 1 }));
    let answer = mailbox.ask("POST", "/api/send", message).await;
    assert_eq!(answer.status, 422);
    // Any other goes as before.
    let none = mailbox
        .save("Boats", json!({ "security": "none" }), None)
        .await;
    let before = mailbox.save("Boats", Value::Null, None).await;
    for uid in [none, before, new] {
        parse(
            &mailbox
                .ask("POST", "/api/send", to_bob(json!({ "draft_uid": uid })))
                .await,
        );
        assert!(received.recv().await.unwrap().1.contains("Hello."));
    }
    assert!(received.try_recv().is_err(), "sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_window_is_told_what_another_one_chose() {
    let (mailbox, mut received) = sending().await;
    let none = || json!({ "security": "none", "technology": null });
    let encrypt = || json!({ "security": "encrypt", "technology": "pgp" });
    let first = mailbox.save("Boats", none(), None).await;
    let second = mailbox.save("Boats", encrypt(), Some(first)).await;
    let theirs = says("encrypt", Some("pgp"), true);

    for more in [
        json!({}),
        json!({ "delay": 30 }),
        json!({ "seen_protection": none() }),
    ] {
        let mut message = to_bob(more);
        message["draft_uid"] = first.into();
        message["protection"] = none();
        let answer = mailbox.ask("POST", "/api/send", message).await;
        assert_eq!(answer.status, 409);
        let said: Value = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(said["draft_protection"], theirs);
        assert!(
            said["error"]
                .as_str()
                .unwrap()
                .contains("in another window"),
            "{said}"
        );
    }
    assert!(received.try_recv().is_err(), "sent");
    // Saving loses neither text, and keeps the choice until the user has seen it.
    let draft = |more: Value| {
        let mut draft = to_bob(more);
        draft["draft_uid"] = first.into();
        draft["protection"] = none();
        draft
    };
    let saved = parse(&mailbox.ask("POST", "/api/drafts", draft(json!({}))).await);
    assert_eq!(saved["changed_elsewhere"], theirs);
    let third = saved["uid"].as_u64().unwrap();
    assert_eq!(
        mailbox.protection(third).await,
        says("encrypt", Some("pgp"), false)
    );
    assert_eq!(mailbox.all("Drafts").len(), 2);
    let seen = draft(json!({ "seen_protection": encrypt() }));
    let saved = parse(&mailbox.ask("POST", "/api/drafts", seen).await);
    assert_eq!(saved["changed_elsewhere"], Value::Null);
    let fourth = saved["uid"].as_u64().unwrap();
    assert_eq!(mailbox.protection(fourth).await, says("none", None, false));
    mailbox.remove(fourth);
    mailbox.remove(third);

    // What is not like it, what is as good, and what the user has decided.
    let send = async |mut message: Value| {
        message["draft_uid"] = first.into();
        parse(&mailbox.ask("POST", "/api/send", message).await);
    };
    send(json!({ "to": ["ann@a.test"], "subject": "Trains", "text": "Hello.", "protection": none() })).await;
    send(to_bob(
        json!({ "protection": encrypt(), "entity": ENCRYPTED }),
    ))
    .await;
    send(to_bob(
        json!({ "protection": none(), "seen_protection": encrypt() }),
    ))
    .await;
    for _ in 0..3 {
        received.recv().await.unwrap();
    }
    assert!(
        mailbox.all("Drafts").iter().any(|(uid, _)| *uid == second),
        "the other's draft"
    );
    // In a folder of drafts that was made anew too.
    let mut message = to_bob(json!({ "protection": none(), "draft_uidvalidity": 1 }));
    message["draft_uid"] = (second + 50).into();
    assert_eq!(mailbox.ask("POST", "/api/send", message).await.status, 409);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_kept_is_asked_about_once_and_not_for_ever() {
    let encrypt = || json!({ "security": "encrypt", "technology": "pgp" });
    let ask = says("ask", None, true);
    let mailbox = Mailbox::new();
    let gone = mailbox.save("Boats", encrypt(), None).await;
    mailbox.remove(gone);
    let one = mailbox.store("Subject: Trains\r\n");
    assert_eq!(mailbox.protection(one).await, ask);
    mailbox.settled(one).await;
    // Not for the next, but for that one as long as it is there.
    let two = mailbox.store("Subject: Planes\r\n");
    assert_eq!(mailbox.protection(two).await, Value::Null);
    assert_eq!(mailbox.protection(one).await, ask);
    // And for what another program makes of it.
    let changed = mailbox.store("To: ann@a.test\r\nSubject: Trains\r\n");
    mailbox.remove(one);
    assert_eq!(mailbox.protection(changed).await, ask);
    mailbox.settled(changed).await;
    // The one that it really is may still come.
    let itself = mailbox.store("Subject: Boats\r\n");
    let kept = says("encrypt", Some("pgp"), true);
    assert_eq!(mailbox.protection(itself).await, kept);
    mailbox.settled(itself).await;
    let like_it = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(like_it).await, Value::Null);

    // After a month a draft that is gone does not come back, and one that is
    // found out stays that.
    mailbox.sql("UPDATE draft_choices SET kept_at = kept_at - 31 * 86400");
    assert_eq!(mailbox.protection(itself).await, kept);
    mailbox.remove(itself);
    let late = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(late).await, Value::Null);
    let there = mailbox.save("Ships", encrypt(), None).await;
    assert_eq!(mailbox.kept(), 2, "that one, and one that is there");
    // The month begins when it is not there any more.
    mailbox.sql("UPDATE draft_choices SET kept_at = kept_at - 31 * 86400");
    mailbox.save("Cars", encrypt(), None).await;
    let changed = mailbox.store("Subject: Ships\r\n");
    mailbox.remove(there);
    assert_eq!(mailbox.protection(changed).await, kept);

    // A folder that was made anew has none of them.
    let mailbox = Mailbox::new();
    for subject in ["Boats", "Trains"] {
        mailbox.save(subject, encrypt(), None).await;
    }
    mailbox.sql("UPDATE draft_choices SET uidvalidity = uidvalidity + 1");
    let first = mailbox.store("Subject: Planes\r\n");
    assert_eq!(mailbox.protection(first).await, ask);
    mailbox.settled(first).await;
    let next = mailbox.store("Subject: Cars\r\n");
    assert_eq!(mailbox.protection(next).await, Value::Null);
    let itself = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(itself).await, kept);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_is_only_marked_as_deleted_was_replaced() {
    let (mailbox, mut received) = sending().await;
    let none = || json!({ "security": "none" });
    let encrypt = json!({ "security": "encrypt" });
    let old = mailbox.save("Boats", encrypt.clone(), None).await;
    let new = mailbox.store("Subject: Boats\r\n");
    let mark = |uid| {
        let flags = vec!["\\Draft".to_string(), "\\Deleted".to_string()];
        imap_state::set_uid_flags(&mailbox.state.mail_root, D, L, "Drafts", uid, flags).unwrap();
    };
    assert_eq!(mailbox.protection(new).await, Value::Null);
    mark(old);
    assert_eq!(mailbox.protection(new).await, says("encrypt", None, true));
    // The window that has the one that was replaced is told.
    let first = mailbox.save("Trains", none(), None).await;
    mailbox.save("Trains", encrypt, None).await;
    let message = json!({ "to": ["ann@a.test"], "subject": "Trains", "text": "Hello.", "protection": none(), "draft_uid": first });
    mark(first);
    let answer = mailbox.ask("POST", "/api/send", message).await;
    assert_eq!(answer.status, 409);
    assert!(received.try_recv().is_err(), "sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_so_many_drafts_are_kept_in_mind() {
    let mailbox = Mailbox::new();
    let first = mailbox
        .save("Boats", json!({ "security": "encrypt" }), None)
        .await;
    mailbox.sql(&format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 199)
         INSERT INTO draft_choices SELECT uidvalidity, uid + 1000 + i, choice, '', '', 'x', '', kept_at, 0
         FROM draft_choices, n WHERE uid = {first}"
    ));
    assert_eq!(mailbox.kept(), 200);
    let last = mailbox
        .save("Trains", json!({ "security": "encrypt" }), None)
        .await;
    assert_eq!(mailbox.kept(), 200);
    // The oldest is gone, and says it itself.
    let conn = rusqlite::Connection::open(mailbox.index()).unwrap();
    let uids = |uid: u64| -> i64 {
        let sql = "SELECT COUNT(*) FROM draft_choices WHERE uid = ?1";
        conn.query_row(sql, [uid as i64], |row| row.get(0)).unwrap()
    };
    assert_eq!((uids(first), uids(last)), (0, 1));
    assert_eq!(
        mailbox.protection(first).await,
        says("encrypt", None, false)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_draft_that_was_meant_is_deleted() {
    let (mailbox, mut received) = sending().await;
    let protection = json!({ "security": "encrypt" });
    let uid = mailbox.save("Boats", protection.clone(), None).await;
    let (folder, _) = imap_state::load_folder(&mailbox.state.mail_root, D, L, "Drafts").unwrap();
    // The number of a folder that was there before.
    let message = |uidvalidity: u64| {
        to_bob(json!({
            "protection": protection, "entity": ENCRYPTED, "draft_uid": uid, "draft_uidvalidity": uidvalidity,
        }))
    };
    let other = message(folder.uidvalidity + 1);
    parse(&mailbox.ask("POST", "/api/drafts", other.clone()).await);
    assert!(mailbox.all("Drafts").iter().any(|(one, _)| *one == uid));
    parse(&mailbox.ask("POST", "/api/send", other).await);
    assert!(mailbox.all("Drafts").iter().any(|(one, _)| *one == uid));
    parse(
        &mailbox
            .ask("POST", "/api/send", message(folder.uidvalidity))
            .await,
    );
    assert!(mailbox.all("Drafts").iter().all(|(one, _)| *one != uid));
    for _ in 0..2 {
        received.recv().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_left_to_do_is_not_done_in_another_account() {
    let (mailbox, mut received) = sending().await;
    let protection = json!({ "security": "encrypt" });
    let uid = mailbox.save("Boats", protection.clone(), None).await;
    let held = hold_writes(&mailbox.index());
    let message =
        to_bob(json!({ "protection": protection, "entity": ENCRYPTED, "draft_uid": uid }));
    let sent = parse(&mailbox.ask("POST", "/api/send", message).await);
    assert_eq!(sent["tidied_later"], true);
    received.recv().await.unwrap();
    // One of the same name, with a draft of the same number.
    without_log(&mailbox.index());
    drop(held);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(mailbox.all("Drafts").len(), 1);
    assert_eq!(mailbox.all("Sent").len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_room_for_a_copy_only_a_readable_draft_of_an_encrypted_message_goes() {
    for (security, entity, left) in [
        ("none", None, 1),
        ("sign", Some(SIGNED), 1),
        ("encrypt", Some(ENCRYPTED), 0),
    ] {
        let (mailbox, mut received) = sending().await;
        let protection = json!({ "security": security });
        let uid = mailbox.save("Boats", protection.clone(), None).await;
        imap_state::set_storage_quota(&mailbox.state.mail_root, D, L, Some(1)).unwrap();
        let message =
            to_bob(json!({ "protection": protection, "entity": entity, "draft_uid": uid }));
        let sent = parse(&mailbox.ask("POST", "/api/send", message).await);
        received.recv().await.unwrap();
        assert_eq!(sent["saved_copy"], false, "{security}");
        assert_eq!(sent["draft_left"], left == 1, "{security}");
        assert_eq!(mailbox.all("Drafts").len(), left, "{security}");
    }
}
