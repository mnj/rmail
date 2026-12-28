//! How a draft is to be protected: kept with it whatever happens to it, never
//! sent along, and nothing goes out that is not protected like that.

use std::sync::Arc;
use std::time::Duration;

use rmail_common::{draft_protection, imap_state, maildir};
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc::UnboundedReceiver};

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

    /// The user opened a draft and wants it to be neither, having seen what was
    /// found out about it.
    async fn decide(&self, uid: u64, seen: Value) -> u64 {
        let draft = to_bob(json!({
            "protection": { "security": "none" }, "seen_protection": seen, "draft_uid": uid,
        }));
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

    fn kept(&self, uid: u64) -> bool {
        let conn = rusqlite::Connection::open(self.index()).unwrap();
        let sql = "SELECT EXISTS (SELECT 1 FROM draft_choices WHERE uid = ?1)";
        conn.query_row(sql, [uid as i64], |row| row.get(0))
            .unwrap_or(false)
    }

    /// Open a draft, and wait until what was found out is kept, which is done
    /// in the background.
    async fn settled(&self, uid: u64) -> Value {
        let protection = self.protection(uid).await;
        for _ in 0..200 {
            if self.kept(uid) {
                return protection;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("what was found out is not kept");
    }

    /// Time passes, during which drafts are saved now and then.
    async fn days(&self, days: u32) {
        self.save("Else", encrypt(), None).await;
        self.sql(&format!(
            "UPDATE draft_choices SET gone_at = gone_at - {days} * 86400"
        ));
        self.save("Else", encrypt(), None).await;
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

fn encrypt() -> Value {
    json!({ "security": "encrypt", "technology": "pgp" })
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
    assert_eq!(mailbox.settled(new).await, kept);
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
    // Once its author has decided, that is over for this one. Which of the two
    // it was is still not known.
    let saved = mailbox.decide(new, json!({ "security": "ask" })).await;
    assert_eq!(mailbox.protection(saved).await, says("none", None, false));
    let another = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(another).await, says("ask", None, true));
    // With only one there is no doubt, nor after deleting one.
    let mailbox = Mailbox::new();
    let one = mailbox.save("Boats", encrypt(), None).await;
    let new = mailbox.store("Subject: Boats\r\n");
    mailbox.remove(one);
    assert_eq!(mailbox.settled(new).await, kept);
    mailbox.decide(new, encrypt()).await;
    let another = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.protection(another).await, Value::Null);
    // One that only goes to the same person need not be this one.
    let one = mailbox.save("Boats", encrypt(), None).await;
    let other = mailbox.store("To: bob@b.test\r\nSubject: Planes\r\n");
    mailbox.remove(one);
    assert_eq!(mailbox.settled(other).await, kept);
    mailbox.decide(other, encrypt()).await;
    let itself = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.settled(itself).await, kept);
    mailbox.decide(itself, encrypt()).await;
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
                .contains("changed, sent or deleted elsewhere"),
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

/// What other programs make of a draft to Bob about boats that was to be
/// encrypted: nothing but its subject, its recipient or neither is left.
const REWRITTEN: [&str; 3] = [
    "Subject: Boats\r\n",
    "To: bob@b.test\r\nSubject: Ships\r\n",
    "Subject: Ships\r\n",
];

fn found(headers: &str) -> Value {
    if headers == REWRITTEN[2] {
        says("ask", None, true)
    } else {
        says("encrypt", Some("pgp"), true)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_was_left_alone_for_long_is_still_known() {
    for headers in REWRITTEN {
        for saves in [false, true] {
            // Changed after all that time.
            let mailbox = Mailbox::new();
            let old = mailbox.save("Boats", encrypt(), None).await;
            if saves {
                mailbox.days(31).await;
                mailbox.days(31).await;
            }
            let new = mailbox.store(headers);
            mailbox.remove(old);
            assert_eq!(mailbox.protection(new).await, found(headers), "{headers}");
            // Changed at once, and opened after all that time.
            let mailbox = Mailbox::new();
            let old = mailbox.save("Boats", encrypt(), None).await;
            let new = mailbox.store(headers);
            mailbox.remove(old);
            if saves {
                mailbox.days(31).await;
                mailbox.days(31).await;
            }
            assert_eq!(mailbox.protection(new).await, found(headers), "{headers}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_is_gone_for_long_is_not_looked_for_everywhere() {
    let mailbox = Mailbox::new();
    let old = mailbox.save("Boats", encrypt(), None).await;
    mailbox.remove(old);
    mailbox.days(31).await;
    for (headers, wanted) in REWRITTEN.into_iter().zip([
        // Too much of a coincidence.
        found(REWRITTEN[0]),
        Value::Null,
        Value::Null,
    ]) {
        let late = mailbox.store(headers);
        assert_eq!(mailbox.protection(late).await, wanted, "{headers}");
    }
    // It is not gone when it can be seen again.
    let mailbox = Mailbox::new();
    let old = mailbox.save("Boats", encrypt(), None).await;
    let flag = |flags: &[&str]| {
        let flags = flags.iter().map(|flag| flag.to_string()).collect();
        imap_state::set_uid_flags(&mailbox.state.mail_root, D, L, "Drafts", old, flags).unwrap();
    };
    flag(&["\\Deleted"]);
    mailbox.days(31).await;
    flag(&[]);
    mailbox.days(0).await;
    let new = mailbox.store(REWRITTEN[2]);
    mailbox.remove(old);
    assert_eq!(mailbox.protection(new).await, found(REWRITTEN[2]));
}

#[tokio::test(flavor = "multi_thread")]
async fn each_of_two_drafts_that_are_alike_is_known() {
    for subjects in [["Boats", "Trains"], ["Boats", "Boats"]] {
        for headers in REWRITTEN {
            let mailbox = Mailbox::new();
            let mut old = Vec::new();
            for subject in subjects {
                old.push(mailbox.save(subject, encrypt(), None).await);
            }
            let new = [mailbox.store(headers), mailbox.store(headers)];
            old.into_iter().for_each(|uid| mailbox.remove(uid));
            for uid in new {
                assert_eq!(mailbox.settled(uid).await, found(headers), "{headers}");
            }
            // Also when they are opened again, and when a third one comes.
            for uid in new {
                assert_eq!(mailbox.protection(uid).await, found(headers), "{headers}");
            }
            let other = mailbox.store("To: ann@a.test\r\nSubject: Planes\r\n");
            // Both are like the one about boats, so where is the other?
            let wanted = if subjects[0] != subjects[1] && headers == REWRITTEN[0] {
                says("ask", None, true)
            } else {
                Value::Null
            };
            assert_eq!(mailbox.protection(other).await, wanted, "{headers}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn of_several_the_one_most_like_it_counts_unless_that_could_be_too_little() {
    let sign = || json!({ "security": "sign", "technology": "pgp" });
    let ask = || says("ask", None, true);
    let draft = |to: &str, subject: &str, protection: Value| json!({ "to": [to], "subject": subject, "text": "Hello.", "protection": protection });
    for (one, other, headers, wanted) in [
        // The same subject, and one of the recipients.
        (
            draft("ann@a.test", "Boats", sign()),
            draft("bob@b.test", "Boats", encrypt()),
            "To: bob@b.test\r\nSubject: Boats\r\n",
            says("encrypt", Some("pgp"), true),
        ),
        // It could still be the other one.
        (
            draft("ann@a.test", "Boats", sign()),
            draft("bob@b.test", "Boats", encrypt()),
            "To: ann@a.test\r\nSubject: Boats\r\n",
            ask(),
        ),
        (
            draft("ann@a.test", "Boats", sign()),
            draft("bob@b.test", "Trains", encrypt()),
            "To: bob@b.test\r\nSubject: Boats\r\n",
            ask(),
        ),
        // A recipient alone does not say much.
        (
            draft("ann@a.test", "Boats", sign()),
            draft("bob@b.test", "Trains", encrypt()),
            "To: ann@a.test\r\nSubject: Planes\r\n",
            ask(),
        ),
        (
            draft("ann@a.test", "Boats", sign()),
            draft("bob@b.test", "Trains", encrypt()),
            "Subject: Boats\r\n",
            says("sign", Some("pgp"), true),
        ),
    ] {
        let mailbox = Mailbox::new();
        for draft in [one, other] {
            let saved = parse(&mailbox.ask("POST", "/api/drafts", draft).await);
            mailbox.remove(saved["uid"].as_u64().unwrap());
        }
        let new = mailbox.store(headers);
        assert_eq!(mailbox.settled(new).await, wanted, "{headers}");
    }
    // What the message is called is certain.
    let mailbox = Mailbox::new();
    let same = "Message-ID: <a@b.test>\r\n";
    let old = mailbox.store(&format!("{same}X-Rmail-Draft-Protection: sign\r\n"));
    mailbox.settled(old).await;
    mailbox.remove(old);
    let other = mailbox.save("Boats", encrypt(), None).await;
    mailbox.remove(other);
    let new = mailbox.store(&format!("{same}Subject: Boats\r\n"));
    assert_eq!(mailbox.protection(new).await, says("sign", None, true));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_is_changed_again_and_again_is_still_known() {
    for (first, second) in [
        (REWRITTEN[0], REWRITTEN[0]),
        (REWRITTEN[1], REWRITTEN[1]),
        (REWRITTEN[2], REWRITTEN[2]),
        (REWRITTEN[0], "Subject: Planes\r\n"),
        (REWRITTEN[1], "Subject: Planes\r\n"),
        (REWRITTEN[2], "Subject: Planes\r\n"),
    ] {
        for opened in [true, false] {
            let mailbox = Mailbox::new();
            let old = mailbox.save("Boats", encrypt(), None).await;
            let new = mailbox.store(first);
            mailbox.remove(old);
            if opened {
                mailbox.settled(new).await;
            }
            let newer = mailbox.store(second);
            mailbox.remove(new);
            let wanted = if second == first {
                found(first)
            } else {
                says("ask", None, true)
            };
            assert_eq!(
                mailbox.settled(newer).await,
                wanted,
                "{first} {second} {opened}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_was_deleted_elsewhere_is_asked_about_once() {
    let mailbox = Mailbox::new();
    let gone = mailbox.save("Boats", encrypt(), None).await;
    mailbox.remove(gone);
    let one = mailbox.store("Subject: Trains\r\n");
    assert_eq!(mailbox.settled(one).await, says("ask", None, true));
    let two = mailbox.store("Subject: Planes\r\n");
    assert_eq!(mailbox.protection(two).await, Value::Null);
    // The one that it really is may still come.
    let itself = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.settled(itself).await, found(REWRITTEN[0]));
    assert_eq!(mailbox.settled(one).await, says("ask", None, true));
    // From guess to guess the time does not begin anew, while each stays what
    // it was found to be.
    mailbox.days(31).await;
    assert_eq!(mailbox.settled(one).await, says("ask", None, true));
    mailbox.remove(one);
    let three = mailbox.store("Subject: Cars\r\n");
    assert_eq!(mailbox.protection(three).await, Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn drafts_are_known_in_a_folder_that_was_made_anew() {
    let mailbox = Mailbox::new();
    let there = mailbox.save("Boats", encrypt(), None).await;
    mailbox.save("Trains", encrypt(), None).await;
    mailbox.sql("UPDATE draft_choices SET uidvalidity = uidvalidity + 1");
    let itself = mailbox.store("Subject: Boats\r\n");
    assert_eq!(mailbox.settled(itself).await, found(REWRITTEN[0]));
    // Two are gone, and one of them explained.
    let first = mailbox.store("Subject: Planes\r\n");
    assert_eq!(mailbox.settled(first).await, says("ask", None, true));
    let next = mailbox.store("Subject: Cars\r\n");
    assert_eq!(mailbox.protection(next).await, Value::Null);
    // What a draft says itself is kept again when it is opened.
    mailbox.sql("DELETE FROM draft_choices");
    mailbox.settled(there).await;
    mailbox.remove(there);
    let new = mailbox.store(REWRITTEN[2]);
    assert_eq!(mailbox.protection(new).await, found(REWRITTEN[2]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_is_put_away_and_taken_back_is_known() {
    let mailbox = Mailbox::new();
    let bulk = async |folder: &str, body: Value| {
        let path = format!("/api/folders/{folder}/messages/bulk");
        let answer = parse(&mailbox.ask("POST", &path, body).await);
        answer["moved_to"]["uids"][0].as_u64().unwrap()
    };
    let away_and_back = async |uid: u64| {
        let away = bulk("Drafts", json!({ "action": "delete", "uids": [uid] })).await;
        let back = json!({ "action": "move", "uids": [away], "target": "Drafts" });
        bulk("Trash", back).await
    };
    // One that says it itself.
    let old = mailbox.save("Boats", encrypt(), None).await;
    let back = away_and_back(old).await;
    assert!(mailbox.kept(back) && !mailbox.kept(old));
    let new = mailbox.store(REWRITTEN[2]);
    mailbox.remove(back);
    assert_eq!(mailbox.settled(new).await, found(REWRITTEN[2]));
    // One that does not.
    let back = away_and_back(new).await;
    assert_eq!(mailbox.protection(back).await, found(REWRITTEN[2]));

    // Another one of the same number is meant when the folder was another.
    let mailbox = Mailbox::new();
    let old = mailbox.save("Boats", encrypt(), None).await;
    mailbox.sql("UPDATE draft_choices SET uidvalidity = uidvalidity + 1");
    let away = json!({ "action": "delete", "uids": [old] });
    let path = "/api/folders/Drafts/messages/bulk";
    parse(&mailbox.ask("POST", path, away).await);
    let new = mailbox.store(REWRITTEN[0]);
    assert_eq!(mailbox.protection(new).await, found(REWRITTEN[0]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_window_learns_what_is_found_out_after_it_was_opened() {
    let (mailbox, mut received) = sending().await;
    let none = || json!({ "security": "none", "technology": null });
    let old = mailbox.save("Boats", encrypt(), None).await;
    // Opened between storing the new one and deleting the old one.
    let new = mailbox.store("To: bob@b.test\r\nSubject: Boats\r\n");
    assert_eq!(mailbox.protection(new).await, Value::Null);
    mailbox.remove(old);
    let message = |more: Value| {
        let mut message = to_bob(more);
        message["draft_uid"] = new.into();
        message["protection"] = none();
        message
    };
    let refused = mailbox.ask("POST", "/api/send", message(json!({}))).await;
    assert_eq!(refused.status, 409);
    let said: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(said["draft_protection"], found(REWRITTEN[0]));
    assert!(received.try_recv().is_err(), "sent");
    let seen = message(json!({ "seen_protection": encrypt() }));
    parse(&mailbox.ask("POST", "/api/send", seen).await);
    received.recv().await.unwrap();
    // The user has decided about it.
    let other = mailbox.store(REWRITTEN[0]);
    assert_eq!(mailbox.protection(other).await, Value::Null);
    // Another window found it out, and then it was deleted.
    let old = mailbox.save("Boats", encrypt(), None).await;
    let new = mailbox.store(REWRITTEN[0]);
    mailbox.remove(old);
    mailbox.settled(new).await;
    mailbox.remove(new);
    let message = to_bob(json!({ "protection": none(), "draft_uid": new }));
    let refused = mailbox.ask("POST", "/api/send", message).await;
    assert_eq!(refused.status, 409);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_window_is_told_that_its_draft_was_sent_encrypted() {
    for saved in [true, false] {
        let (mailbox, mut received) = sending().await;
        let none = || json!({ "security": "none", "technology": null });
        let theirs = mailbox.save("Boats", none(), None).await;
        let ours = if saved {
            mailbox.save("Boats", encrypt(), Some(theirs)).await
        } else {
            theirs
        };
        let message = to_bob(json!({
            "protection": encrypt(), "entity": ENCRYPTED, "draft_uid": ours,
        }));
        parse(&mailbox.ask("POST", "/api/send", message).await);
        received.recv().await.unwrap();
        let message = |more: Value| {
            let mut message = to_bob(more);
            message["draft_uid"] = theirs.into();
            message["protection"] = none();
            message
        };
        let refused = mailbox.ask("POST", "/api/send", message(json!({}))).await;
        assert_eq!(refused.status, 409, "{saved}");
        assert!(received.try_recv().is_err(), "sent");
        // No other program changes one that was sent.
        for headers in REWRITTEN {
            let other = mailbox.store(headers);
            assert_eq!(mailbox.protection(other).await, Value::Null, "{headers}");
        }
        let seen = message(json!({ "seen_protection": encrypt() }));
        parse(&mailbox.ask("POST", "/api/send", seen).await);
        received.recv().await.unwrap();
        // And it is not kept for ever.
        assert!(mailbox.kept(ours));
        mailbox.days(31).await;
        assert!(!mailbox.kept(ours));
    }
}

/// The classifier asks this before it gives a draft that says nothing to a model.
#[tokio::test(flavor = "multi_thread")]
async fn it_is_known_that_a_draft_to_encrypt_may_have_lost_its_choice() {
    let (mailbox, mut received) = sending().await;
    let may_be_lost = || draft_protection::may_be_lost(&mailbox.state().mail_root, D, L).unwrap();
    assert!(!may_be_lost());
    let sign = json!({ "security": "sign", "technology": "pgp" });
    mailbox.save("Planes", sign, None).await;
    assert!(!may_be_lost());
    let old = mailbox.save("Boats", encrypt(), None).await;
    assert!(may_be_lost());
    let new = mailbox.store(REWRITTEN[0]);
    mailbox.remove(old);
    assert!(may_be_lost());
    mailbox.settled(new).await;
    assert!(may_be_lost());
    let message = to_bob(json!({
        "protection": encrypt(), "entity": ENCRYPTED, "draft_uid": new,
    }));
    parse(&mailbox.ask("POST", "/api/send", message).await);
    received.recv().await.unwrap();
    assert!(!may_be_lost());
    // One that was deleted elsewhere counts for a time, from when it is missed.
    let age = || mailbox.sql("UPDATE draft_choices SET gone_at = gone_at - 31 * 86400");
    let gone = mailbox.save("Boats", encrypt(), None).await;
    assert!(may_be_lost());
    age();
    mailbox.remove(gone);
    assert!(may_be_lost());
    age();
    assert!(!may_be_lost());
    // One that is there counts for as long as it is, also one that was guessed.
    mailbox.sql("DELETE FROM draft_choices");
    let gone = mailbox.save("Boats", encrypt(), None).await;
    mailbox.remove(gone);
    let guessed = mailbox.store("Subject: Cars\r\n");
    mailbox.settled(guessed).await;
    age();
    assert!(may_be_lost());
    mailbox.remove(guessed);
    assert!(!may_be_lost());
}

/// The time of one that was taken back starts anew, whoever has seen that.
#[tokio::test(flavor = "multi_thread")]
async fn a_draft_that_was_taken_back_is_not_gone_for_long_when_it_goes() {
    for webmail_saw_it_gone in [false, true] {
        let mailbox = Mailbox::new();
        let root = &mailbox.state().mail_root;
        let may_be_lost = || draft_protection::may_be_lost(root, D, L).unwrap();
        // Webmail looks what is gone when it saves one that is protected.
        let sign = || json!({ "security": "sign" });
        let old = mailbox.save("Boats", encrypt(), None).await;
        let mark = |flags: &[&str]| {
            let flags = flags.iter().map(|flag| flag.to_string()).collect();
            imap_state::set_uid_flags(root, D, L, "Drafts", old, flags).unwrap();
        };
        let a_month = || mailbox.sql("UPDATE draft_choices SET gone_at = gone_at - 31 * 86400");
        mark(&["\\Draft", "\\Deleted"]);
        assert!(may_be_lost());
        if webmail_saw_it_gone {
            a_month();
            mailbox.save("Else", sign(), None).await;
            assert!(!may_be_lost());
        }
        mark(&["\\Draft"]);
        assert!(may_be_lost());
        a_month();
        // Another program changes it, twice.
        let first = mailbox.store(REWRITTEN[2]);
        mailbox.remove(old);
        assert!(may_be_lost(), "{webmail_saw_it_gone}");
        mailbox.save("Else", sign(), None).await;
        let second = mailbox.store(REWRITTEN[2]);
        mailbox.remove(first);
        assert!(may_be_lost(), "{webmail_saw_it_gone}");
        let asked = found(REWRITTEN[2]);
        assert_eq!(
            mailbox.protection(second).await,
            asked,
            "{webmail_saw_it_gone}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_read_is_asked() {
    for damage in [
        "UPDATE draft_choices SET choice = 'rot13'",
        "UPDATE draft_choices SET subject = x'ff', recipients = x'ff'",
        "UPDATE draft_choices SET choice = x'00'",
        "ALTER TABLE draft_choices DROP COLUMN gone_at",
        "DROP TABLE draft_choices; CREATE TABLE draft_choices (other)",
    ] {
        let mailbox = Mailbox::new();
        let old = mailbox.save("Boats", encrypt(), None).await;
        let new = mailbox.store(REWRITTEN[0]);
        mailbox.remove(old);
        mailbox.sql(damage);
        let asked = says("ask", None, true);
        assert_eq!(mailbox.protection(new).await, asked, "{damage}");
        // A draft is saved nevertheless.
        let uid = mailbox.save("Trains", encrypt(), None).await;
        assert_eq!(
            mailbox.protection(uid).await,
            says("encrypt", Some("pgp"), false)
        );
    }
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
    // When that is sent or saved after all, the new one is still there.
    let message = to_bob(json!({ "protection": encrypt, "entity": ENCRYPTED, "draft_uid": old }));
    let newer = mailbox.store("Subject: Boats\r\n");
    parse(&mailbox.ask("POST", "/api/send", message).await);
    received.recv().await.unwrap();
    assert!(mailbox.all("Drafts").iter().all(|(uid, _)| *uid != old));
    assert_eq!(mailbox.protection(newer).await, says("encrypt", None, true));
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
    // Many more that are there or gone for a short time, and that are long gone.
    let many = |from: u64, closed: &str| {
        mailbox.sql(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
             INSERT INTO draft_choices
             SELECT uidvalidity, {from} + i, choice, '', '', 'x', '', 0, 0,
                 strftime('%s') - 4000 + i, {closed}, {closed}
             FROM draft_choices, n WHERE uid = {first}"
        ));
    };
    many(1000, "NULL");
    many(2000, "1");
    let last = mailbox
        .save("Trains", json!({ "security": "encrypt" }), None)
        .await;
    assert!(mailbox.kept(first) && mailbox.kept(last));
    let kept = |from: u64| (from + 1..=from + 300).filter(|uid| mailbox.kept(*uid));
    assert_eq!(kept(1000).count(), 300);
    // The oldest go.
    assert_eq!(
        kept(2000).collect::<Vec<_>>(),
        (2101..=2300).collect::<Vec<_>>()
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

const EXAMPLE_ALIAS: &str = "sales@example.test";

impl Mailbox {
    fn alias(&self) {
        let db = &self.state().db_path;
        rmail_common::db::add_alias(db, EXAMPLE_ALIAS, &["user@example.test"]).unwrap();
    }

    fn identity(&self, name: &str, email: &str) {
        let root = &self.state().mail_root;
        let conn = rmail_common::jmap::store::open(root, D, L).unwrap();
        conn.execute(
            "INSERT INTO jmap_identities(id, name, email, text_signature, html_signature)
             VALUES(?1, ?1, ?2, '', '')",
            [name, email],
        )
        .unwrap();
    }

    async fn identities(&self) -> Vec<String> {
        let all = parse(&self.ask("GET", "/api/identities", Value::Null).await);
        let email = |one: &Value| one["email"].as_str().unwrap().to_string();
        all.as_array().unwrap().iter().map(email).collect()
    }
}

/// Who a draft is from stays, also when that is not the user any more: they
/// are asked, and nothing is sent until they have chosen.
/// Whoever stops waiting looks in Sent, so it has to be there.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_nobody_waits_for_any_longer_is_still_in_sent() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut mailbox = Mailbox::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    Arc::get_mut(&mut mailbox.state).unwrap().submission = Some(listener.local_addr().unwrap());
    let (arrived, answer) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (has_arrived, may_answer) = (arrived.clone(), answer.clone());
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.split();
        write.write_all(b"220 test\r\n").await.unwrap();
        let mut lines = BufReader::new(read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let reply = match line.split(' ').next().unwrap() {
                "." => {
                    has_arrived.notify_one();
                    may_answer.notified().await;
                    "250 queued"
                }
                "DATA" => "354 go",
                "AUTH" => "235 ok",
                "EHLO" | "MAIL" | "RCPT" => "250 ok",
                _ => continue,
            };
            if write
                .write_all(format!("{reply}\r\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let draft = mailbox
        .save("Boats", json!({ "security": "none" }), None)
        .await;
    let message = to_bob(json!({ "protection": { "security": "none" }, "draft_uid": draft }));
    tokio::select! {
        early = mailbox.ask("POST", "/api/send", message) => panic!("answered: {}", early.status),
        () = arrived.notified() => {}
    }
    assert!(mailbox.all("Sent").is_empty());
    answer.notify_one();
    mailbox.until(0, 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_stays_from_whom_it_was_written() {
    let (mailbox, _received) = sending().await;
    // The own one is made with the first question.
    assert_eq!(mailbox.identities().await, ["user@example.test"]);
    mailbox.alias();
    mailbox.identity("Sales", EXAMPLE_ALIAS);
    assert_eq!(
        mailbox.identities().await,
        [EXAMPLE_ALIAS, "user@example.test"]
    );
    let save = async |more: Value| {
        let saved = parse(&mailbox.ask("POST", "/api/drafts", to_bob(more)).await);
        let uid = saved["uid"].as_u64().unwrap();
        mailbox.open(uid).await["from"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let sales = json!({ "identity_id": "Sales", "draft_from": "Eve <eve@b.test>" });
    assert_eq!(save(sales.clone()).await, "\"Sales\" <sales@example.test>");

    rmail_common::db::remove_alias(&mailbox.state().db_path, EXAMPLE_ALIAS).unwrap();
    assert_eq!(mailbox.identities().await, ["user@example.test"]);
    // The window was opened before that, or after.
    for id in [json!("Sales"), Value::Null] {
        let from = "\"Doe, Sales\" <sales@example.test>";
        let kept = json!({ "identity_id": id, "draft_from": from });
        assert_eq!(save(kept).await, from);
    }
    // Nothing goes out from there, nor from another address instead.
    let answer = mailbox.ask("POST", "/api/send", to_bob(sales)).await;
    assert_eq!(answer.status, 422);
    let why = String::from_utf8_lossy(&answer.body).to_string();
    assert!(why.contains("not yours any more"), "{why}");
    assert!(mailbox.all("Sent").is_empty());

    // Nobody is named: it is from the user.
    for from in ["", "Sales"] {
        let from = save(json!({ "draft_from": from })).await;
        assert_eq!(from, "user@example.test");
    }
    // All of the field stays, with whatever is in it, however often it is saved.
    for (from, kept) in [
        ("User <user@example.test>, Jo <jo@x.test>", ""),
        ("Jo <jo@x.test>, User <user@example.test>", ""),
        ("\"jo holm\"@x.test", ""),
        ("Jo <\"jo, holm\"@x.test>", ""),
        ("Jo <jo@[192.0.2.1]>", ""),
        ("\"S\u{f8}r, Jo\" <jo@x.test>, a@b.test", ""),
        (
            "Us: jo@x.test, user@example.test;",
            "jo@x.test, user@example.test",
        ),
    ] {
        let kept = if kept.is_empty() { from } else { kept };
        assert_eq!(save(json!({ "draft_from": from })).await, kept);
        assert_eq!(save(json!({ "draft_from": kept })).await, kept);
    }
    // Of one address with a long name the address stays.
    for name in ["x".repeat(2000), "x ".repeat(1000), "\u{f8}".repeat(400)] {
        let kept = save(json!({ "draft_from": format!("{name} <jo@x.test>") })).await;
        assert!(
            kept.contains('\u{2026}') && kept.ends_with(" <jo@x.test>"),
            "{kept}"
        );
        assert!(kept.chars().count() < 80, "{kept}");
        assert_eq!(save(json!({ "draft_from": kept })).await, kept);
    }
    let address = format!("Jo <{}@x.test>", "x".repeat(2000));
    // What cannot be kept is from nobody that there is, and never from the user.
    let long = format!("User <user@example.test>, {} <a@b.test>", "x".repeat(2000));
    let many = "user@example.test, ".repeat(200_000);
    for from in ["<@>", "a(b)@", "@", "\"<@", ",@,", &long, &many, &address] {
        let lost = save(json!({ "draft_from": from })).await;
        assert!(
            lost.ends_with("<unknown@sender.invalid>"),
            "{from:.50} is {lost}"
        );
        assert!(lost.len() < 100, "{lost}");
        assert_eq!(save(json!({ "draft_from": lost })).await, lost);
    }
    let from = save(json!({ "draft_from": "Eve\r\nBcc: a@b.test\r\n <eve@b.test>" })).await;
    assert!(from.ends_with("<eve@b.test>"), "{from}");
    let (_, last) = mailbox.all("Drafts").pop().unwrap();
    assert!(!String::from_utf8(last).unwrap().contains("\nBcc:"));
}

/// Whoever saves a draft has one connection to the database, and needs no other
/// for that: with the last one it would wait for itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_draft_is_saved_with_the_last_connection() {
    let mailbox = Mailbox::new();
    let first = mailbox.save("Boats", encrypt(), None).await;
    let gone = mailbox.save("Cars", encrypt(), None).await;
    mailbox.remove(gone);
    let root = mailbox.state().mail_root.clone();
    let open = || rmail_common::jmap::store::open(&root, D, L).unwrap();
    // All but one of those that there can be.
    let held: Vec<_> = (0..7).map(|_| open()).collect();
    let begun = std::time::Instant::now();
    let uid = mailbox.save("Boats", encrypt(), Some(first)).await;
    let took = begun.elapsed();
    drop(held);
    assert!(took < Duration::from_secs(4), "waited {took:?}");
    assert!(mailbox.kept(uid) && !mailbox.kept(first));
    let missed = "SELECT gone_at IS NOT NULL FROM draft_choices WHERE uid = ?1";
    assert!(
        open()
            .query_row(missed, [gone as i64], |row| row.get::<_, bool>(0))
            .unwrap()
    );
}

/// The Assist menu sends nothing of a draft that is, or may be, to be encrypted.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_of_a_draft_to_encrypt_goes_to_a_model() {
    let mailbox = Mailbox::new();
    let root = mailbox.state().mail_root.clone();
    let mut conn = rmail_common::settings::open(&mailbox.state().db_path).unwrap();
    let on = [
        ("classifier.enabled".to_string(), Some(json!(true))),
        (
            "classifier.chat_model".to_string(),
            Some(json!("model.gguf")),
        ),
    ];
    rmail_common::settings::write_raw(&mut conn, &on.into_iter().collect()).unwrap();
    // A stand-in for the classifier daemon, that counts what it gets.
    let socket = rmail_common::classifier_control::socket_path(&root);
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (asked, mut requests) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        while let Ok((stream, _)) = listener.accept().await {
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            asked.send(line).unwrap();
            let reply =
                json!({"ok": true, "data": {"summary": "A boat.", "labels": [], "events": []}});
            let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
        }
    });
    let mut check = async |folder: &str, uid: u64, kept: bool, what: &str| {
        let path = format!("/api/folders/{folder}/messages/{uid}");
        let detail = parse(&mailbox.ask("GET", &path, Value::Null).await);
        assert_eq!(detail["kept_from_ai"] == true, kept, "{what}: {detail}");
        for action in ["summary", "labels", "extract"] {
            let (ai, wanted) = (format!("{path}/ai"), json!({ "action": action }));
            let answer = mailbox.ask("POST", &ai, wanted).await;
            let said = String::from_utf8_lossy(&answer.body).to_string();
            if kept {
                assert_eq!(answer.status, 409, "{what}, {action}: {said}");
                assert!(said.contains("to be encrypted"), "{said}");
                assert!(
                    requests.try_recv().is_err(),
                    "{what}, {action}: it was sent"
                );
            } else {
                assert_eq!(answer.status, 200, "{what}, {action}: {said}");
                assert!(requests.try_recv().is_ok(), "{what}, {action}");
            }
        }
    };
    let store = |folder: &str, text: &str, draft: bool| {
        let flags = if draft {
            vec!["\\Draft".into()]
        } else {
            vec![]
        };
        let text = format!("From: user@example.test\r\n{text}\r\nHello.\r\n");
        imap_state::append_message(&root, D, L, folder, text.as_bytes(), flags)
            .unwrap()
            .1
    };
    // Nothing is kept in mind yet.
    let silent = mailbox.store("Subject: Planes\r\n");
    check("Drafts", silent, false, "a draft of another program").await;
    for (security, kept) in [
        ("none", false),
        ("sign", false),
        ("encrypt", true),
        ("sign-encrypt", true),
        ("ask", true),
    ] {
        let uid = mailbox
            .save("Boats", json!({ "security": security }), None)
            .await;
        check("Drafts", uid, kept, security).await;
        mailbox.remove(uid);
        if kept {
            mailbox.sql("DELETE FROM draft_choices");
        }
    }
    // Where the author has put it, but not in mail that anybody can have written.
    let field = "X-Rmail-Draft-Protection: encrypt\r\n";
    let moved = store("Projects", field, false);
    check("Projects", moved, true, "in another folder").await;
    let received = format!("Received: from a.test by b.test; now\r\n{field}");
    let received = store("Projects", &received, false);
    check("Projects", received, false, "received").await;
    // Written anew by another program, which does not take the choice over.
    let old = mailbox.save("Boats", encrypt(), None).await;
    let new = mailbox.store(REWRITTEN[0]);
    mailbox.remove(old);
    check("Drafts", new, true, "changed by another program").await;
    let elsewhere = store("Projects", "Subject: Boats\r\n", true);
    check("Projects", elsewhere, true, "it may be that one").await;
    let other = store("Projects", "Subject: Boats\r\n", false);
    check("Projects", other, false, "no draft").await;
}
