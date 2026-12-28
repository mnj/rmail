//! End-to-end JMAP tests over the HTTP router.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, header};
use base64::Engine;
use rmail_common::http::Peer;
use rmail_common::throttle::AuthThrottle;
use rmail_common::{acl, db, imap_state, websession};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::account_id;
use crate::api::tests::route;
use crate::api::{AppState, router};

pub(super) const USER: &str = "user@example.test";
pub(super) const FRIEND: &str = "friend@example.test";
const USING: &[&str] = &[
    super::CORE,
    super::MAIL,
    super::SUBMISSION,
    super::VACATION,
    super::CONTACTS,
    super::CALENDARS,
    super::BLOB,
    super::QUOTA,
];

pub(super) fn state(
    td: &tempfile::TempDir,
    submission: Option<std::net::SocketAddr>,
) -> Arc<AppState> {
    let db_path = td.path().join("accounts.sqlite");
    db::init_db(&db_path).unwrap();
    for address in [USER, FRIEND] {
        db::add_mailbox(&db_path, address, Some("plain:secret"), None, None).unwrap();
    }
    let mail_root = td.path().join("mail");
    for local in ["user", "friend"] {
        imap_state::init_account(&mail_root, "example.test", local).unwrap();
    }
    Arc::new(AppState {
        mail_root,
        db_path,
        static_dir: td.path().join("static"),
        session_secret: b"test secret".to_vec(),
        secure_cookies: false,
        throttle: AuthThrottle::default(),
        revoked: websession::RevocationList::default(),
        submission,
        oauth: None,
        jmap_logins: Default::default(),
        shutdown: None,
        assist_limiter: Default::default(),
    })
}

fn basic(address: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{address}:{password}"))
    )
}

pub(super) async fn send(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    send_with(state, method, path, auth, body, &[]).await
}

async fn send_with(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Vec<u8>,
    extra: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "mail.example.test");
    if path.starts_with("/jmap/api") {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let mut request = builder.body(Body::from(body)).unwrap();
    request
        .extensions_mut()
        .insert(Peer(Some("192.0.2.1:40000".parse().unwrap())));
    let response = router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.to_string(),
                value.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

/// A JMAP client for one user.
pub(super) struct Client {
    state: Arc<AppState>,
    pub(super) auth: String,
}

impl Client {
    pub(super) fn new(state: &Arc<AppState>, address: &str) -> Self {
        Self {
            state: state.clone(),
            auth: basic(address, "secret"),
        }
    }

    /// Run method calls; returns the methodResponses.
    pub(super) async fn call(&self, calls: Value) -> Vec<Value> {
        // Submission is only a known capability when sending is set up.
        let using = USING
            .iter()
            .filter(|capability| {
                self.state.submission.is_some() || **capability != super::SUBMISSION
            })
            .collect::<Vec<_>>();
        let request = json!({"using": using, "methodCalls": calls});
        let (status, _, body) = send(
            &self.state,
            "POST",
            "/jmap/api/",
            Some(&self.auth),
            request.to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let response: Value = serde_json::from_slice(&body).unwrap();
        response["methodResponses"].as_array().unwrap().clone()
    }

    /// One method call; returns its arguments, asserting the name.
    pub(super) async fn one(&self, name: &str, args: Value) -> Value {
        let responses = self.call(json!([[name, args, "c1"]])).await;
        assert_eq!(responses[0][0], name, "{responses:?}");
        responses[0][1].clone()
    }

    pub(super) async fn mailbox_id(&self, account: &str, role_or_name: &str) -> String {
        let mailboxes = self.one("Mailbox/get", json!({"accountId": account})).await;
        mailboxes["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mailbox| mailbox["role"] == role_or_name || mailbox["name"] == role_or_name)
            .unwrap_or_else(|| panic!("no mailbox {role_or_name}: {mailboxes}"))["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

pub(super) fn deliver(state: &AppState, local: &str, folder: &str, message: &str) {
    imap_state::append_message(
        &state.mail_root,
        "example.test",
        local,
        folder,
        message.as_bytes(),
        Vec::new(),
    )
    .unwrap();
}

#[tokio::test]
async fn session_needs_credentials_and_describes_the_accounts() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let (status, headers, _) = send(&state, "GET", "/.well-known/jmap", None, Vec::new()).await;
    assert_eq!(status, 401);
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "www-authenticate" && value.starts_with("Basic"))
    );
    let wrong = basic(USER, "nope");
    let (status, _, _) = send(&state, "GET", "/jmap/session", Some(&wrong), Vec::new()).await;
    assert_eq!(status, 401);

    let auth = basic(USER, "secret");
    let (status, _, body) = send(&state, "GET", "/.well-known/jmap", Some(&auth), Vec::new()).await;
    assert_eq!(status, 200);
    let session: Value = serde_json::from_slice(&body).unwrap();
    let own = account_id(USER);
    assert_eq!(session["username"], USER);
    assert_eq!(session["primaryAccounts"][super::MAIL], own);
    assert_eq!(session["accounts"][&own]["isPersonal"], true);
    assert_eq!(session["apiUrl"], "http://mail.example.test/jmap/api/");
    assert!(session["capabilities"][super::CORE]["maxObjectsInGet"].is_u64());
    // Sending is off, so submission is not offered.
    assert!(session["capabilities"].get(super::SUBMISSION).is_none());
}

#[tokio::test]
async fn request_errors_follow_rfc_8620() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let auth = basic(USER, "secret");
    let (status, _, body) = send(
        &state,
        "POST",
        "/jmap/api",
        Some(&auth),
        b"not json".to_vec(),
    )
    .await;
    assert_eq!(status, 400);
    assert!(String::from_utf8_lossy(&body).contains("notJSON"));
    let request = json!({"using": ["urn:example:nope"], "methodCalls": []});
    let (status, _, body) = send(
        &state,
        "POST",
        "/jmap/api",
        Some(&auth),
        request.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, 400);
    assert!(String::from_utf8_lossy(&body).contains("unknownCapability"));

    // A browser's cross-site form post never reaches authentication.
    let request =
        json!({"using": [super::CORE], "methodCalls": [["Core/echo", {}, "x"]]}).to_string();
    for headers in [
        &[("sec-fetch-site", "cross-site")][..],
        &[("origin", "https://evil.example")][..],
    ] {
        let (status, _, _) = send_with(
            &state,
            "POST",
            "/jmap/api/",
            Some(&auth),
            request.clone().into_bytes(),
            headers,
        )
        .await;
        assert_eq!(status, 403);
    }
    let (status, _, _) = send_with(
        &state,
        "POST",
        "/jmap/api/",
        Some(&auth),
        request.clone().into_bytes(),
        &[("origin", "http://mail.example.test")],
    )
    .await;
    assert_eq!(status, 200);

    let client = Client::new(&state, USER);
    let responses = client
        .call(json!([
            ["Nope/get", {}, "a"],
            ["Email/get", {"#ids": {"resultOf": "x", "name": "Email/query", "path": "/ids"}}, "b"],
            ["Email/changes", {"sinceState": "999999"}, "c"],
            ["Email/queryChanges", {"sinceQueryState": "1"}, "d"],
            ["Mailbox/get", {"accountId": "a00"}, "e"],
            ["Core/echo", {"hello": true}, "f"],
        ]))
        .await;
    let kinds = responses
        .iter()
        .map(|response| response[1]["type"].as_str().unwrap_or("").to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        kinds[..5],
        [
            "unknownMethod",
            "invalidResultReference",
            "cannotCalculateChanges",
            "cannotCalculateChanges",
            "accountNotFound"
        ]
    );
    assert_eq!(responses[5], json!(["Core/echo", {"hello": true}, "f"]));
}

#[tokio::test]
async fn mail_round_trip() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let own = account_id(USER);

    let mailboxes = client.one("Mailbox/get", json!({})).await;
    let roles = mailboxes["list"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|mailbox| mailbox["role"].as_str())
        .collect::<Vec<_>>();
    assert!(
        roles.contains(&"inbox") && roles.contains(&"sent") && roles.contains(&"drafts"),
        "{roles:?}"
    );
    let start = mailboxes["state"].as_str().unwrap().to_string();
    let inbox = client.mailbox_id(&own, "inbox").await;
    let drafts = client.mailbox_id(&own, "drafts").await;

    // A new mailbox, created and used in the same request.
    let responses = client
        .call(json!([
            ["Mailbox/set", {"create": {"p": {"name": "Projects", "parentId": null}}}, "0"],
            ["Mailbox/get", {"ids": ["#p"], "properties": ["name", "myRights"]}, "1"],
        ]))
        .await;
    let projects = responses[0][1]["created"]["p"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(responses[1][1]["list"][0]["name"], "Projects");
    assert_eq!(responses[1][1]["list"][0]["myRights"]["mayDelete"], true);

    // Mail arrives by delivery, not through JMAP.
    deliver(
        &state,
        "user",
        "INBOX",
        "From: Alice <alice@x.test>\r\nTo: user@example.test\r\nSubject: The plan\r\nMessage-ID: <plan@x.test>\r\nDate: Thu, 30 Oct 2014 14:12:00 +0000\r\n\r\nHere is the plan.\r\n",
    );
    let changed = client
        .one("Email/changes", json!({"sinceState": start}))
        .await;
    assert_eq!(changed["created"].as_array().unwrap().len(), 1);
    let delivered = changed["created"][0].as_str().unwrap().to_string();
    let mailbox_changes = client
        .one("Mailbox/changes", json!({"sinceState": start}))
        .await;
    assert!(
        mailbox_changes["created"]
            .as_array()
            .unwrap()
            .contains(&json!(projects))
    );

    // Query with a back-reference into Email/get.
    let responses = client
        .call(json!([
            ["Email/query", {"filter": {"inMailbox": inbox, "text": "plan"}, "sort": [{"property": "receivedAt", "isAscending": false}], "calculateTotal": true}, "q"],
            ["Email/get", {"#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["subject", "from", "preview", "threadId", "mailboxIds", "keywords", "textBody", "bodyValues"], "fetchTextBodyValues": true, "bodyProperties": ["partId", "type"]}, "g"],
            ["Thread/get", {"#ids": {"resultOf": "g", "name": "Email/get", "path": "/list/*/threadId"}}, "t"],
            ["SearchSnippet/get", {"filter": {"text": "plan"}, "#emailIds": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "s"],
        ]))
        .await;
    assert_eq!(responses[0][1]["ids"], json!([delivered]));
    assert_eq!(responses[0][1]["total"], 1);
    let email = &responses[1][1]["list"][0];
    assert_eq!(email["subject"], "The plan");
    assert_eq!(
        email["from"],
        json!([{"name": "Alice", "email": "alice@x.test"}])
    );
    assert_eq!(email["preview"], "Here is the plan.");
    assert_eq!(email["keywords"], json!({}));
    assert_eq!(
        email["textBody"],
        json!([{"partId": "1", "type": "text/plain"}])
    );
    assert_eq!(email["bodyValues"]["1"]["value"], "Here is the plan.\n");
    assert_eq!(responses[2][1]["list"][0]["emailIds"], json!([delivered]));
    assert_eq!(
        responses[3][1]["list"][0]["subject"],
        "The <mark>plan</mark>"
    );

    // Read it and file it: keywords and mailbox membership.
    let before = client.one("Email/get", json!({"ids": []})).await["state"]
        .as_str()
        .unwrap()
        .to_string();
    let updated = client
        .one(
            "Email/set",
            json!({"update": {delivered.clone(): {"keywords/$seen": true, "mailboxIds": {projects.clone(): true}}}}),
        )
        .await;
    assert!(updated["updated"].get(&delivered).is_some(), "{updated}");
    let email = client
        .one(
            "Email/get",
            json!({"ids": [delivered], "properties": ["keywords", "mailboxIds"]}),
        )
        .await;
    assert_eq!(email["list"][0]["keywords"], json!({"$seen": true}));
    assert_eq!(
        email["list"][0]["mailboxIds"],
        json!({projects.clone(): true})
    );
    let changed = client
        .one("Email/changes", json!({"sinceState": before}))
        .await;
    assert_eq!(changed["updated"], json!([delivered]));
    let counts = client
        .one("Mailbox/changes", json!({"sinceState": before}))
        .await;
    assert_eq!(
        counts["updatedProperties"],
        json!([
            "totalEmails",
            "unreadEmails",
            "totalThreads",
            "unreadThreads"
        ])
    );

    // A draft with an uploaded attachment.
    let (status, _, body) = send(
        &state,
        "POST",
        &format!("/jmap/upload/{own}/"),
        Some(&client.auth),
        b"%PDF-1.4 tiny".to_vec(),
    )
    .await;
    assert_eq!(status, 201);
    let blob: Value = serde_json::from_slice(&body).unwrap();
    let created = client
        .one(
            "Email/set",
            json!({"create": {"d": {
                "mailboxIds": {drafts.clone(): true},
                "keywords": {"$draft": true},
                "from": [{"name": "User", "email": USER}],
                "to": [{"name": "Jørgen", "email": "j@x.test"}],
                "subject": "Re: The plan ✓",
                "inReplyTo": ["plan@x.test"],
                "references": ["plan@x.test"],
                "bodyValues": {"t": {"value": "Looks good.\n"}, "h": {"value": "<p>Looks good.</p>"}},
                "textBody": [{"partId": "t", "type": "text/plain"}],
                "htmlBody": [{"partId": "h", "type": "text/html"}],
                "attachments": [{"blobId": blob["blobId"], "type": "application/pdf", "name": "plan.pdf"}],
            }}}),
        )
        .await;
    let draft = &created["created"]["d"];
    let draft_id = draft["id"].as_str().expect("draft created").to_string();
    // The reply joins the original's thread.
    let original = client
        .one(
            "Email/get",
            json!({"ids": [delivered], "properties": ["threadId"]}),
        )
        .await;
    assert_eq!(draft["threadId"], original["list"][0]["threadId"]);
    let fetched = client
        .one(
            "Email/get",
            json!({"ids": [draft_id], "properties": ["subject", "to", "hasAttachment", "attachments", "htmlBody", "bodyValues", "keywords"], "fetchHTMLBodyValues": true}),
        )
        .await;
    let fetched = &fetched["list"][0];
    assert_eq!(fetched["subject"], "Re: The plan ✓");
    assert_eq!(fetched["to"][0]["name"], "Jørgen");
    assert_eq!(fetched["hasAttachment"], true);
    assert_eq!(fetched["keywords"], json!({"$draft": true}));
    assert_eq!(fetched["attachments"][0]["name"], "plan.pdf");
    let html_part = fetched["htmlBody"][0]["partId"].as_str().unwrap();
    assert_eq!(
        fetched["bodyValues"][html_part]["value"],
        "<p>Looks good.</p>\n"
    );
    let attachment_blob = fetched["attachments"][0]["blobId"].as_str().unwrap();
    let (status, headers, body) = send(
        &state,
        "GET",
        &format!("/jmap/download/{own}/{attachment_blob}/plan.pdf?accept=application/pdf"),
        Some(&client.auth),
        Vec::new(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"%PDF-1.4 tiny");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "content-type" && value == "application/pdf")
    );

    // Destroying removes every copy.
    let before = client.one("Email/get", json!({"ids": []})).await["state"]
        .as_str()
        .unwrap()
        .to_string();
    let destroyed = client
        .one("Email/set", json!({"destroy": [draft_id]}))
        .await;
    assert_eq!(destroyed["destroyed"], json!([draft_id]));
    let changed = client
        .one("Email/changes", json!({"sinceState": before}))
        .await;
    assert_eq!(changed["destroyed"], json!([draft_id]));
    let gone = client.one("Email/get", json!({"ids": [draft_id]})).await;
    assert_eq!(gone["notFound"], json!([draft_id]));

    // A non-empty mailbox is only destroyed when asked to remove its mail.
    let refused = client
        .one("Mailbox/set", json!({"destroy": [projects]}))
        .await;
    assert_eq!(
        refused["notDestroyed"][&projects]["type"],
        "mailboxHasEmail"
    );
    let removed = client
        .one(
            "Mailbox/set",
            json!({"destroy": [projects], "onDestroyRemoveEmails": true}),
        )
        .await;
    assert_eq!(removed["destroyed"], json!([projects]));
}

#[tokio::test]
async fn shared_mailboxes_are_a_separate_account_within_the_grants() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    imap_state::create_folder(&state.mail_root, "example.test", "friend", "Team").unwrap();
    deliver(
        &state,
        "friend",
        "Team",
        "Subject: team news\r\n\r\nNews.\r\n",
    );
    deliver(
        &state,
        "friend",
        "INBOX",
        "Subject: private\r\n\r\nSecret.\r\n",
    );
    let team = imap_state::find_folder(&state.mail_root, "example.test", "friend", "Team")
        .unwrap()
        .unwrap();
    acl::set_rights(
        &state.db_path,
        FRIEND,
        &team.mailbox_id,
        USER,
        acl::Rights::parse("lr").unwrap(),
    )
    .unwrap();

    let auth = basic(USER, "secret");
    let (_, _, body) = send(&state, "GET", "/jmap/session", Some(&auth), Vec::new()).await;
    let session: Value = serde_json::from_slice(&body).unwrap();
    let shared = account_id(FRIEND);
    assert_eq!(session["accounts"][&shared]["isPersonal"], false);
    assert_eq!(session["accounts"][&shared]["isReadOnly"], true);
    assert_eq!(session["accounts"][&shared]["name"], FRIEND);

    let client = Client::new(&state, USER);
    let mailboxes = client
        .one("Mailbox/get", json!({"accountId": shared}))
        .await;
    let list = mailboxes["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{mailboxes}");
    assert_eq!(list[0]["name"], "Team");
    assert_eq!(list[0]["myRights"]["mayReadItems"], true);
    assert_eq!(list[0]["myRights"]["maySetSeen"], false);
    // The owner's subscriptions are not the grantee's to change.
    assert_eq!(list[0]["isSubscribed"], true);
    let subscriptions =
        || imap_state::list_subscriptions(&state.mail_root, "example.test", "friend").unwrap();
    let before = subscriptions();
    let refused = client
        .one("Mailbox/set", json!({"accountId": shared, "update": {team.mailbox_id.clone(): {"isSubscribed": false}}}))
        .await;
    assert_eq!(
        refused["notUpdated"][&team.mailbox_id]["type"],
        "invalidProperties"
    );
    assert_eq!(subscriptions(), before);

    let all = client
        .one("Email/query", json!({"accountId": shared}))
        .await;
    let ids = all["ids"].as_array().unwrap().clone();
    assert_eq!(ids.len(), 1, "only the shared mailbox's mail: {all}");
    let email = client
        .one(
            "Email/get",
            json!({"accountId": shared, "ids": ids, "properties": ["subject"]}),
        )
        .await;
    assert_eq!(email["list"][0]["subject"], "team news");

    // Read-only: keywords and new mailboxes are refused.
    let refused = client
        .one("Email/set", json!({"accountId": shared, "update": {ids[0].as_str().unwrap(): {"keywords/$seen": true}}}))
        .await;
    assert_eq!(
        refused["notUpdated"][ids[0].as_str().unwrap()]["type"],
        "forbidden"
    );
    let refused = client
        .one("Mailbox/set", json!({"accountId": shared, "create": {"x": {"name": "Mine", "parentId": team.mailbox_id}}}))
        .await;
    assert_eq!(refused["notCreated"]["x"]["type"], "forbidden");
    // The owner's other mail stays invisible, even by id.
    let owner_inbox = imap_state::load_folder(&state.mail_root, "example.test", "friend", "INBOX")
        .unwrap()
        .1;
    let private = owner_inbox[0].email_id.clone();
    let hidden = client
        .one("Email/get", json!({"accountId": shared, "ids": [private]}))
        .await;
    assert_eq!(hidden["notFound"], json!([private]));

    // Copying a shared email into the user's own account.
    let own = account_id(USER);
    let inbox = client.mailbox_id(&own, "inbox").await;
    let copied = client
        .one(
            "Email/copy",
            json!({"fromAccountId": shared, "accountId": own, "create": {"c": {"id": ids[0], "mailboxIds": {inbox: true}}}}),
        )
        .await;
    assert!(copied["created"]["c"]["id"].is_string(), "{copied}");
}

/// A submission service that accepts everything and reports what it got.
pub(crate) async fn fake_submission(
    mail_root: std::path::PathBuf,
) -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<(Vec<String>, String)>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).split(b'\n');
            write.write_all(b"220 test\r\n").await.unwrap();
            let mut envelope = Vec::new();
            let mut data = String::new();
            let mut in_data = false;
            while let Ok(Some(mut line)) = lines.next_segment().await {
                line.pop_if(|byte| *byte == b'\r');
                // Lines that are not UTF-8 are shown as Latin-1.
                let line = String::from_utf8(line).unwrap_or_else(|error| {
                    error.as_bytes().iter().map(|byte| *byte as char).collect()
                });
                if in_data {
                    if line == "." {
                        in_data = false;
                        write.write_all(b"250 queued\r\n").await.unwrap();
                    } else {
                        data.push_str(&line);
                        data.push('\n');
                    }
                    continue;
                }
                let reply: &[u8] = if line.starts_with("EHLO") {
                    b"250 test\r\n"
                } else if let Some(token) = line.strip_prefix("AUTH X-RMAIL-WEBMAIL ") {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(token)
                        .unwrap();
                    let key = rmail_common::runtime::webmail_submission_key(&mail_root).unwrap();
                    if decoded == format!("{USER}\0{key}").into_bytes() {
                        b"235 ok\r\n"
                    } else {
                        b"535 no\r\n"
                    }
                } else if line.starts_with("MAIL FROM:") || line.starts_with("RCPT TO:") {
                    envelope.push(line.clone());
                    b"250 ok\r\n"
                } else if line == "DATA" {
                    in_data = true;
                    b"354 go\r\n"
                } else if line == "QUIT" {
                    write.write_all(b"221 bye\r\n").await.unwrap();
                    break;
                } else {
                    b"250 ok\r\n"
                };
                write.write_all(reply).await.unwrap();
            }
            if !data.is_empty() {
                tx.send((envelope, data)).unwrap();
            }
        }
    });
    (address, rx)
}

#[tokio::test]
async fn a_forwarded_message_does_not_tell_who_got_it_secretly() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let own = account_id(USER);
    let drafts = client.mailbox_id(&own, "drafts").await;
    let (localpart, domain) = USER.split_once('@').unwrap();
    rmail_common::imap_state::deliver_message(
        &state.mail_root,
        domain,
        localpart,
        b"From: user@example.test\r\nTo: ann@x.test\r\nBcc: hidden@x.test\r\nX-Rmail-Draft-Protection: sign\r\nSubject: Sent\r\n\r\nText\r\n",
    )
    .unwrap();
    let found = client.one("Email/query", json!({})).await;
    let original = found["ids"][0].clone();
    let created = client
        .one(
            "Email/set",
            json!({"create": {"d": {
                "mailboxIds": {drafts: true},
                "to": [{"email": "bob@x.test"}],
                "bcc": [{"email": "secret@x.test"}],
                "subject": "Fwd: Sent",
                "bodyValues": {"t": {"value": "See below"}},
                "textBody": [{"partId": "t", "type": "text/plain"}],
                "attachments": [{"blobId": original, "type": "message/rfc822", "name": "sent.eml"}],
            }}}),
        )
        .await;
    assert!(created["created"]["d"]["id"].is_string(), "{created}");
    let drafts =
        rmail_common::imap_state::load_folder(&state.mail_root, domain, localpart, "Drafts")
            .unwrap()
            .1;
    let data = std::fs::read(&drafts[0].path).unwrap();
    let root = rmail_common::jmap::mime::parse(&data);
    let attached = root
        .sub_parts
        .iter()
        .find(|part| part.content_type == "message/rfc822")
        .unwrap()
        .decoded(&data);
    let attached = String::from_utf8(attached).unwrap();
    assert!(
        attached.contains("Subject: Sent")
            && !attached.contains("hidden@")
            && !attached.contains("X-Rmail-Draft"),
        "{attached}"
    );
    assert!(
        String::from_utf8_lossy(&data).contains("secret@x.test"),
        "its own stay in the draft"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn submission_sends_the_draft_and_files_it_as_sent() {
    let td = tempfile::tempdir().unwrap();
    let mail_root = td.path().join("mail");
    std::fs::create_dir_all(&mail_root).unwrap();
    let (address, mut received) = fake_submission(mail_root).await;
    let state = state(&td, Some(address));
    let client = Client::new(&state, USER);
    let own = account_id(USER);
    let drafts = client.mailbox_id(&own, "drafts").await;
    let sent = client.mailbox_id(&own, "sent").await;
    let identities = client.one("Identity/get", json!({})).await;
    let identity = identities["list"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(identities["list"][0]["email"], USER);

    let responses = client
        .call(json!([
            ["Email/set", {"create": {"draft": {
                "mailboxIds": {drafts.clone(): true},
                "keywords": {"$draft": true, "$seen": true},
                "from": [{"email": USER}],
                "to": [{"email": "to@x.test"}],
                "bcc": [{"email": "hidden@x.test"}],
                "subject": "Hello",
                "bodyValues": {"b": {"value": "Hi there"}},
                "textBody": [{"partId": "b"}],
            }}}, "0"],
            ["EmailSubmission/set", {
                "create": {"send": {"identityId": identity, "emailId": "#draft"}},
                "onSuccessUpdateEmail": {"#send": {
                    format!("mailboxIds/{drafts}"): null,
                    format!("mailboxIds/{sent}"): true,
                    "keywords/$draft": null,
                }},
            }, "1"],
        ]))
        .await;
    assert!(
        responses[1][1]["created"]["send"]["id"].is_string(),
        "{responses:?}"
    );
    assert_eq!(responses[2][0], "Email/set", "{responses:?}");
    let (envelope, data) = received.recv().await.unwrap();
    assert_eq!(envelope[0], format!("MAIL FROM:<{USER}>"));
    assert!(envelope.contains(&"RCPT TO:<to@x.test>".to_string()));
    assert!(envelope.contains(&"RCPT TO:<hidden@x.test>".to_string()));
    assert!(!data.to_ascii_lowercase().contains("bcc:"), "{data}");
    assert!(data.contains("Hi there"));

    let email_id = responses[0][1]["created"]["draft"]["id"].as_str().unwrap();
    let email = client
        .one(
            "Email/get",
            json!({"ids": [email_id], "properties": ["mailboxIds", "keywords"]}),
        )
        .await;
    assert_eq!(email["list"][0]["mailboxIds"], json!({sent: true}));
    assert_eq!(email["list"][0]["keywords"], json!({"$seen": true}));
    let submissions = client.one("EmailSubmission/get", json!({})).await;
    assert_eq!(submissions["list"][0]["undoStatus"], "final");

    // A From the identity does not own is refused.
    let responses = client
        .call(json!([
            ["Email/set", {"create": {"spoof": {
                "mailboxIds": {drafts: true},
                "from": [{"email": "boss@example.test"}],
                "to": [{"email": "to@x.test"}],
                "subject": "Pay this",
            }}}, "0"],
            ["EmailSubmission/set", {"create": {"s": {"identityId": identity, "emailId": "#spoof"}}}, "1"],
        ]))
        .await;
    assert_eq!(responses[1][1]["notCreated"]["s"]["type"], "forbiddenFrom");
}

#[tokio::test]
async fn vacation_response_is_a_singleton_that_delivery_reads() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let initial = client.one("VacationResponse/get", json!({})).await;
    assert_eq!(initial["list"][0]["id"], "singleton");
    assert_eq!(initial["list"][0]["isEnabled"], false);

    let set = client
        .one(
            "VacationResponse/set",
            json!({
                "update": {"singleton": {
                    "isEnabled": true,
                    "fromDate": "2026-12-20T00:00:00Z",
                    "toDate": "2027-01-04T00:00:00Z",
                    "subject": "Away",
                    "textBody": "Back in January.",
                }},
                "create": {"x": {"isEnabled": true}},
                "destroy": ["singleton"],
            }),
        )
        .await;
    assert!(set["updated"].get("singleton").is_some(), "{set}");
    assert_eq!(set["notCreated"]["x"]["type"], "singleton");
    assert_eq!(set["notDestroyed"]["singleton"]["type"], "singleton");
    assert_ne!(set["oldState"], set["newState"]);

    let fetched = client
        .one(
            "VacationResponse/get",
            json!({"ids": ["singleton", "other"]}),
        )
        .await;
    assert_eq!(fetched["list"][0]["fromDate"], "2026-12-20T00:00:00Z");
    assert_eq!(fetched["list"][0]["textBody"], "Back in January.");
    assert_eq!(fetched["notFound"], json!(["other"]));
    let stored = db::get_vacation_response(&state.db_path, USER).unwrap();
    assert!(stored.enabled);
    assert!(
        stored.active_at(
            chrono::DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
                .unwrap()
                .timestamp()
        )
    );
    assert!(
        !stored.active_at(
            chrono::DateTime::parse_from_rfc3339("2027-01-05T00:00:00Z")
                .unwrap()
                .timestamp()
        )
    );

    let invalid = client
        .one(
            "VacationResponse/set",
            json!({"update": {"singleton": {"fromDate": "soon"}}}),
        )
        .await;
    assert_eq!(
        invalid["notUpdated"]["singleton"]["type"],
        "invalidProperties"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn delayed_sending_holds_until_release_and_can_be_cancelled() {
    let td = tempfile::tempdir().unwrap();
    let mail_root = td.path().join("mail");
    std::fs::create_dir_all(&mail_root).unwrap();
    let (address, mut received) = fake_submission(mail_root).await;
    let state = state(&td, Some(address));
    let client = Client::new(&state, USER);
    let own = account_id(USER);

    let (_, _, body) = send(
        &state,
        "GET",
        "/jmap/session",
        Some(&client.auth),
        Vec::new(),
    )
    .await;
    let session: Value = serde_json::from_slice(&body).unwrap();
    let submission = &session["accounts"][&own]["accountCapabilities"][super::SUBMISSION];
    assert_eq!(
        submission["maxDelayedSend"],
        rmail_common::hold::MAX_HOLD_SECONDS
    );
    assert!(submission["submissionExtensions"]["FUTURERELEASE"].is_array());

    let drafts = client.mailbox_id(&own, "drafts").await;
    let identity = client.one("Identity/get", json!({})).await["list"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let send_later = |parameters: Value| {
        json!([
            ["Email/set", {"create": {"d": {
                "mailboxIds": {drafts.clone(): true},
                "from": [{"email": USER}],
                "to": [{"email": "to@x.test"}],
                "subject": "Later",
                "bodyValues": {"b": {"value": "Tomorrow"}},
                "textBody": [{"partId": "b"}],
            }}}, "0"],
            ["EmailSubmission/set", {"create": {"s": {
                "identityId": identity,
                "emailId": "#d",
                "envelope": {
                    "mailFrom": {"email": USER, "parameters": parameters},
                    "rcptTo": [{"email": "to@x.test"}],
                },
            }}}, "1"],
        ])
    };
    let responses = client.call(send_later(json!({"HOLDFOR": "3600"}))).await;
    let created = &responses[1][1]["created"]["s"];
    assert_eq!(created["undoStatus"], "pending", "{responses:?}");
    let submission_id = created["id"].as_str().unwrap().to_string();
    let held =
        rmail_common::hold::due(&state.mail_root, chrono::Utc::now().timestamp() + 7200).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(
        held[0].submission_id.as_deref(),
        Some(submission_id.as_str())
    );
    assert!(
        received.try_recv().is_err(),
        "nothing is sent before the release"
    );

    let cancelled = client
        .one(
            "EmailSubmission/set",
            json!({"update": {submission_id.clone(): {"undoStatus": "canceled"}}}),
        )
        .await;
    assert!(
        cancelled["updated"].get(&submission_id).is_some(),
        "{cancelled}"
    );
    assert!(
        rmail_common::hold::due(&state.mail_root, chrono::Utc::now().timestamp() + 7200)
            .unwrap()
            .is_empty()
    );
    let record = client
        .one("EmailSubmission/get", json!({"ids": [submission_id]}))
        .await;
    assert_eq!(record["list"][0]["undoStatus"], "canceled");
    let again = client
        .one(
            "EmailSubmission/set",
            json!({"update": {submission_id.clone(): {"undoStatus": "canceled"}}}),
        )
        .await;
    assert_eq!(again["notUpdated"][&submission_id]["type"], "cannotUnsend");

    let too_late = client
        .call(send_later(json!({"HOLDFOR": "99999999"})))
        .await;
    assert_eq!(
        too_late[1][1]["notCreated"]["s"]["type"],
        "invalidProperties"
    );
}

#[tokio::test]
async fn contacts_are_address_books_and_jscontact_cards() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let (_, _, body) = send(
        &state,
        "GET",
        "/jmap/session",
        Some(&basic(USER, "secret")),
        vec![],
    )
    .await;
    let session: Value = serde_json::from_slice(&body).unwrap();
    assert!(session["capabilities"].get(super::CONTACTS).is_some());
    assert_eq!(
        session["primaryAccounts"][super::CONTACTS],
        account_id(USER)
    );

    let books = client.one("AddressBook/get", json!({})).await;
    let default = books["list"][0].clone();
    assert_eq!(default["isDefault"], true, "{books}");
    assert_eq!(default["myRights"]["mayWrite"], true);
    let book = default["id"].as_str().unwrap().to_string();
    let cards_state = client.one("ContactCard/get", json!({"ids": []})).await["state"].clone();

    // A card made over JMAP is a vCard CardDAV clients see.
    let created = client
        .one(
            "ContactCard/set",
            json!({"create": {"k1": {
                "@type": "Card", "version": "1.0",
                "addressBookIds": {&book: true},
                "name": {"components": [{"kind": "given", "value": "Ann"}, {"kind": "surname", "value": "Lee"}]},
                "emails": {"e1": {"address": "ann@example.test", "contexts": {"work": true}}},
                "phones": {"p1": {"number": "+45 1234", "features": {"mobile": true}}},
                "anniversaries": {"k1": {"kind": "birth", "date": {"@type": "PartialDate", "month": 4, "day": 12}}},
            }}}),
        )
        .await;
    let id = created["created"]["k1"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{created}"))
        .to_string();
    let conn = rmail_common::jmap::store::open(&state.mail_root, "example.test", "user").unwrap();
    let collection = rmail_common::dav::store::collection(
        &conn,
        rmail_common::dav::store::Kind::AddressBook,
        "default",
    )
    .unwrap()
    .unwrap();
    let objects = rmail_common::dav::store::objects(&conn, &collection).unwrap();
    assert_eq!(objects.len(), 1);
    let vcard = &objects[0].data;
    assert!(
        vcard.contains("EMAIL;TYPE=work:ann@example.test")
            && vcard.contains("TEL;TYPE=cell:+45 1234"),
        "{vcard}"
    );
    assert!(vcard.contains("BDAY:--04-12"), "{vcard}");

    let card = client.one("ContactCard/get", json!({"ids": [&id]})).await;
    let card = &card["list"][0];
    assert_eq!(card["name"]["full"], "Ann Lee");
    assert_eq!(card["phones"]["p1"]["features"]["mobile"], true);
    assert_eq!(card["anniversaries"]["k1"]["date"]["month"], 4);

    // Changes since the empty state: one card created.
    let changes = client
        .one("ContactCard/changes", json!({"sinceState": cards_state}))
        .await;
    assert_eq!(changes["created"], json!([&id]), "{changes}");
    let after_create = changes["newState"].clone();

    // A patch keeps lines webmail and JMAP do not know.
    let with_photo = vcard.replace("END:VCARD", "X-CUSTOM:kept\r\nEND:VCARD");
    rmail_common::dav::store::put(&conn, &collection, &objects[0].name, &with_photo, &|_| true)
        .unwrap()
        .unwrap();
    let updated = client
        .one(
            "ContactCard/set",
            json!({"update": {&id: {"emails/e1/address": "ann@new.test", "notes": {"n1": {"note": "Met at the fair"}}}}}),
        )
        .await;
    assert!(updated["updated"].get(&id).is_some(), "{updated}");
    let vcard = rmail_common::dav::store::objects(&conn, &collection).unwrap()[0]
        .data
        .clone();
    assert!(
        vcard.contains("X-CUSTOM:kept")
            && vcard.contains("ann@new.test")
            && vcard.contains("NOTE:Met at the fair"),
        "{vcard}"
    );
    let changes = client
        .one("ContactCard/changes", json!({"sinceState": after_create}))
        .await;
    assert_eq!(changes["updated"], json!([&id]), "{changes}");
    assert_eq!(changes["created"], json!([]));

    // A birthday JSContact cannot show survives an unrelated edit.
    let card_now = rmail_common::dav::store::objects(&conn, &collection).unwrap()[0].clone();
    let year_only = card_now.data.replace("BDAY:--04-12", "BDAY:1985");
    rmail_common::dav::store::put(&conn, &collection, &card_now.name, &year_only, &|_| true)
        .unwrap()
        .unwrap();
    let edited = client
        .one(
            "ContactCard/set",
            json!({"update": {&id: {"titles": {"t1": {"name": "Buyer"}}}}}),
        )
        .await;
    assert!(edited["updated"].get(&id).is_some(), "{edited}");
    let vcard = rmail_common::dav::store::objects(&conn, &collection).unwrap()[0]
        .data
        .clone();
    assert!(
        vcard.contains("BDAY:1985") && vcard.contains("TITLE:Buyer"),
        "{vcard}"
    );

    // What cannot be stored is refused, not dropped; nor can a card move.
    let refused = client
        .one(
            "ContactCard/set",
            json!({
                "create": {"k2": {"addressBookIds": {&book: true}, "name": {"full": "X"}, "speakToAs": {"grammaticalGender": "neuter"}}},
                "update": {&id: {"addressBookIds": {"b999": true}}},
            }),
        )
        .await;
    assert_eq!(
        refused["notCreated"]["k2"]["properties"],
        json!(["speakToAs"]),
        "{refused}"
    );
    assert_eq!(
        refused["notUpdated"][&id]["properties"],
        json!(["addressBookIds"])
    );

    // Query by text, and a new book.
    let found = client
        .one(
            "ContactCard/query",
            json!({"filter": {"text": "fair"}, "calculateTotal": true}),
        )
        .await;
    assert_eq!(found["ids"], json!([&id]));
    assert_eq!(found["total"], 1);
    let none = client
        .one(
            "ContactCard/query",
            json!({"filter": {"operator": "NOT", "conditions": [{"email": "ann"}]}}),
        )
        .await;
    assert_eq!(none["ids"], json!([]));
    let book_state = client.one("AddressBook/get", json!({"ids": []})).await["state"].clone();
    let made = client
        .one(
            "AddressBook/set",
            json!({"create": {"n": {"name": "Suppliers", "sortOrder": 3}}}),
        )
        .await;
    let new_book = made["created"]["n"]["id"].as_str().unwrap().to_string();
    let book_changes = client
        .one("AddressBook/changes", json!({"sinceState": book_state}))
        .await;
    assert_eq!(book_changes["created"], json!([&new_book]));

    // Destroying: a book with cards needs onDestroyRemoveContents.
    let kept = client
        .one("AddressBook/set", json!({"destroy": [&book]}))
        .await;
    assert_eq!(
        kept["notDestroyed"][&book]["type"],
        "addressBookHasContents"
    );
    let gone = client
        .one("ContactCard/set", json!({"destroy": [&id]}))
        .await;
    assert_eq!(gone["destroyed"], json!([&id]));
    let changes = client
        .one("ContactCard/changes", json!({"sinceState": after_create}))
        .await;
    assert_eq!(changes["destroyed"], json!([&id]), "{changes}");
    let removed = client
        .one("AddressBook/set", json!({"destroy": [&new_book]}))
        .await;
    assert_eq!(removed["destroyed"], json!([&new_book]));
}

#[tokio::test]
async fn calendars_are_jscalendar_events_over_the_caldav_store() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let (_, _, body) = send(
        &state,
        "GET",
        "/jmap/session",
        Some(&basic(USER, "secret")),
        vec![],
    )
    .await;
    let session: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        session["primaryAccounts"][super::CALENDARS],
        account_id(USER)
    );

    let calendars = client.one("Calendar/get", json!({})).await;
    let default = calendars["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["isDefault"] == true)
        .unwrap_or_else(|| panic!("{calendars}"))
        .clone();
    let calendar = default["id"].as_str().unwrap().to_string();
    assert_eq!(default["myRights"]["mayWriteAll"], true);
    let empty = client.one("CalendarEvent/get", json!({"ids": []})).await["state"].clone();

    let created = client
        .one(
            "CalendarEvent/set",
            json!({"create": {"e1": {
                "@type": "Event",
                "calendarIds": {&calendar: true},
                "title": "Design review",
                "description": "Bring the drafts",
                "locations": {"l1": {"@type": "Location", "name": "Room 2"}},
                "start": "2026-10-22T14:00:00",
                "timeZone": "Europe/Copenhagen",
                "duration": "PT1H30M",
                "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "weekly"}],
                "participants": {
                    "me": {"@type": "Participant", "roles": {"owner": true}, "sendTo": {"imip": format!("mailto:{USER}")}},
                    "ann": {"@type": "Participant", "roles": {"attendee": true}, "sendTo": {"imip": "mailto:ann@remote.test"}},
                },
                "status": "confirmed",
                "freeBusyStatus": "busy",
            }}}),
        )
        .await;
    let id = created["created"]["e1"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{created}"))
        .to_string();

    let conn = rmail_common::jmap::store::open(&state.mail_root, "example.test", "user").unwrap();
    let stored = rmail_common::dav::store::find_by_uid(
        &conn,
        created["created"]["e1"]["uid"].as_str().unwrap(),
    )
    .unwrap()
    .unwrap()
    .1;
    let data = stored.data.replace("\r\n ", "");
    assert!(
        data.contains("DTSTART;TZID=Europe/Copenhagen:20261022T140000"),
        "{data}"
    );
    assert!(
        data.contains("RRULE:FREQ=WEEKLY")
            && data.contains("ann@remote.test")
            && data.contains("LOCATION:Room 2"),
        "{data}"
    );

    let got = client.one("CalendarEvent/get", json!({"ids": [&id], "properties": ["title", "start", "timeZone", "duration", "recurrenceRules", "participants", "utcStart"]})).await;
    let event = &got["list"][0];
    assert_eq!(event["start"], "2026-10-22T14:00:00");
    assert_eq!(event["duration"], "PT1H30M");
    assert_eq!(event["utcStart"], "2026-10-22T12:00:00Z");
    assert_eq!(event["recurrenceRules"][0]["frequency"], "weekly");
    assert!(
        event["participants"]
            .as_object()
            .unwrap()
            .values()
            .any(|p| p["participationStatus"] == "needs-action")
    );

    let changes = client
        .one("CalendarEvent/changes", json!({"sinceState": empty}))
        .await;
    assert_eq!(changes["created"], json!([&id]));
    let after_create = changes["newState"].clone();

    // A patch keeps what JMAP does not show (here a property a client added).
    let extra = stored
        .data
        .replace("END:VEVENT", "X-CLIENT-THING:kept\r\nEND:VEVENT");
    let cal =
        rmail_common::dav::store::collections(&conn, rmail_common::dav::store::Kind::Calendar)
            .unwrap()
            .into_iter()
            .find(|c| c.name == "default")
            .unwrap();
    rmail_common::dav::store::put(&conn, &cal, &stored.name, &extra, &|_| true)
        .unwrap()
        .unwrap();
    let patched = client.one("CalendarEvent/set", json!({"update": {&id: {"title": "Design review (moved)", "start": "2026-10-22T15:00:00"}}})).await;
    assert!(patched["updated"].get(&id).is_some(), "{patched}");
    let data = rmail_common::dav::store::object(&conn, &cal, &stored.name)
        .unwrap()
        .unwrap()
        .data
        .replace("\r\n ", "");
    assert!(
        data.contains("X-CLIENT-THING:kept")
            && data.contains("SUMMARY:Design review (moved)")
            && data.contains("T150000"),
        "{data}"
    );
    let changes = client
        .one("CalendarEvent/changes", json!({"sinceState": after_create}))
        .await;
    assert_eq!(changes["updated"], json!([&id]));

    // Refused rather than dropped; an event stays in its calendar.
    let refused = client
        .one(
            "CalendarEvent/set",
            json!({
                "create": {"e2": {"calendarIds": {&calendar: true}, "title": "x", "start": "2026-10-23T10:00:00", "duration": "PT1H", "alerts": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT15M"}}}}},
                "update": {&id: {"calendarIds": {"cal999": true}}},
            }),
        )
        .await;
    assert_eq!(
        refused["notCreated"]["e2"]["properties"],
        json!(["alerts"]),
        "{refused}"
    );
    assert_eq!(
        refused["notUpdated"][&id]["properties"],
        json!(["calendarIds"])
    );

    // A later occurrence of the weekly event matches a later time range.
    let later = client
        .one(
            "CalendarEvent/query",
            json!({"filter": {"after": "2026-12-01T00:00:00Z", "before": "2026-12-31T00:00:00Z"}}),
        )
        .await;
    assert_eq!(later["ids"], json!([&id]), "{later}");
    // A UID that is not URL-safe stays the UID, under a generated name.
    let odd = client
        .one("CalendarEvent/set", json!({"create": {"o": {"calendarIds": {&calendar: true}, "uid": "a/b c@x.test", "title": "Odd", "start": "2026-11-02T10:00:00", "duration": "PT1H"}}}))
        .await;
    assert_eq!(odd["created"]["o"]["uid"], "a/b c@x.test", "{odd}");
    let odd_name = rmail_common::dav::store::find_by_uid(&conn, "a/b c@x.test")
        .unwrap()
        .unwrap()
        .1
        .name;
    assert!(!odd_name.contains(['/', ' ', '@']), "{odd_name}");
    client
        .one(
            "CalendarEvent/set",
            json!({"destroy": [odd["created"]["o"]["id"]]}),
        )
        .await;
    // A calendar update with one bad key changes nothing.
    let bad = client
        .one(
            "Calendar/set",
            json!({"update": {&calendar: {"name": "Renamed", "unknown": 1}}}),
        )
        .await;
    assert!(bad["notUpdated"].get(&calendar).is_some());
    let unchanged = client
        .one("Calendar/get", json!({"ids": [&calendar]}))
        .await;
    assert_ne!(unchanged["list"][0]["name"], "Renamed");

    // Query by time and text; a new calendar; destroying needs care.
    let found = client.one("CalendarEvent/query", json!({"filter": {"after": "2026-10-22T00:00:00Z", "before": "2026-10-23T00:00:00Z", "text": "moved"}, "calculateTotal": true})).await;
    assert_eq!(
        (found["ids"].clone(), found["total"].clone()),
        (json!([&id]), json!(1))
    );
    let none = client
        .one(
            "CalendarEvent/query",
            json!({"filter": {"before": "2026-10-01T00:00:00Z"}}),
        )
        .await;
    assert_eq!(none["ids"], json!([]));
    let made = client
        .one(
            "Calendar/set",
            json!({"create": {"c": {"name": "Team", "color": "#3366ff"}}}),
        )
        .await;
    let team = made["created"]["c"]["id"].as_str().unwrap().to_string();
    let kept = client
        .one("Calendar/set", json!({"destroy": [&calendar]}))
        .await;
    assert_eq!(kept["notDestroyed"][&calendar]["type"], "calendarHasEvent");
    assert_eq!(
        client
            .one("CalendarEvent/set", json!({"destroy": [&id]}))
            .await["destroyed"],
        json!([&id])
    );
    assert_eq!(
        client
            .one("Calendar/set", json!({"destroy": [&team]}))
            .await["destroyed"],
        json!([&team])
    );
    let identities = client.one("ParticipantIdentity/get", json!({})).await;
    assert_eq!(
        identities["list"][0]["calendarAddress"],
        format!("mailto:{USER}")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_event_stream_ends_when_the_sign_in_changes() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let mut request = Request::builder()
        .uri("/jmap/eventsource/?types=*&closeafter=no&ping=0")
        .header("authorization", basic(USER, "secret"))
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(Peer(Some("192.0.2.1:40000".parse().unwrap())));
    let ended = crate::api::tests::while_sign_in_changes(&state, route(request, &state)).await;
    assert_eq!(ended.status, 200);
}

async fn sign_in(state: &Arc<AppState>, address: &str, password: &str) -> u16 {
    let auth = basic(address, password);
    let (status, _, _) = send(state, "GET", "/jmap/session", Some(&auth), Vec::new()).await;
    status
}

#[tokio::test]
async fn a_device_with_an_old_password_locks_out_nobody_else() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    // It goes on by itself, with the same password each time.
    for _ in 0..20 {
        assert_eq!(sign_in(&state, USER, "old password").await, 401);
        assert_eq!(sign_in(&state, "nobody@example.test", "old").await, 401);
    }
    assert_eq!(sign_in(&state, FRIEND, "secret").await, 200);
    assert_eq!(sign_in(&state, USER, "secret").await, 200);
    // Refused by memory only while it is wrong.
    db::add_mailbox(&state.db_path, USER, Some("plain:old password"), None, None).unwrap();
    assert_eq!(sign_in(&state, USER, "old password").await, 200);
    assert_eq!(sign_in(&state, USER, "secret").await, 401);
}

#[tokio::test]
async fn guesses_at_one_account_leave_those_signed_in_there_alone() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let (_, phone) =
        rmail_common::two_factor::create_app_password(&state.db_path, USER, "Phone").unwrap();
    assert_eq!(sign_in(&state, FRIEND, "secret").await, 200);
    for n in 0..5 {
        assert_eq!(sign_in(&state, USER, &format!("guess {n}")).await, 401);
    }
    // No more guesses from there, not even right ones...
    assert_eq!(sign_in(&state, USER, "secret").await, 429);
    assert_eq!(sign_in(&state, "third@example.test", "guess").await, 429);
    // ...but an app password is none, and the friend is known there.
    assert_eq!(sign_in(&state, USER, &phone).await, 200);
    assert_eq!(sign_in(&state, FRIEND, "secret").await, 200);
    // Which gives no more guesses at the friend's account than any other.
    for n in 0..5 {
        assert_eq!(sign_in(&state, FRIEND, &format!("guess {n}")).await, 401);
    }
    assert_eq!(sign_in(&state, FRIEND, "secret").await, 429);
}

/// A client that has gone away is noticed also when it asked for no pings,
/// so that it does not go on holding its connection.
#[tokio::test(start_paused = true)]
async fn an_event_stream_nobody_reads_ends() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let served = tokio::spawn(rmail_common::http::serve_connection(
        server,
        None,
        router(state.clone()),
        None,
    ));
    let request = format!(
        "GET /jmap/eventsource/?types=*&closeafter=no&ping=0 HTTP/1.1\r\nHost: h\r\nAuthorization: {}\r\n\r\n",
        basic(USER, "secret")
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut start = [0u8; 15];
    client.read_exact(&mut start).await.unwrap();
    assert_eq!(&start, b"HTTP/1.1 200 OK");
    drop(client);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(120), served).await;
    let _ = ended.expect("noticed").unwrap();
}

/// A query whose client is gone, or was told that it took too long, would keep
/// everybody from writing to the account until it is through.
#[tokio::test]
async fn a_query_ends_with_its_request() {
    use rmail_common::jmap::store;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    for _ in 0..3 {
        let data = b"Subject: x\r\n\r\n";
        imap_state::append_message(&root, "example.test", "user", "INBOX", data, vec![]).unwrap();
    }
    store::sync_account(&root, "example.test", "user").unwrap();
    let (started, mut running) = tokio::sync::mpsc::unbounded_channel();
    let (given_up, wait) = std::sync::mpsc::channel::<()>();
    let (ended, end) = tokio::sync::oneshot::channel();
    let request = super::blocking(move || {
        let conn = store::open(&root, "example.test", "user")?;
        let everything = store::Scan {
            mailbox: None,
            unseen: false,
            reads: &|_| true,
            order: store::ReceivedOrder::NewestFirst,
            fields: false,
            copies: false,
        };
        let result = store::scan(&conn, &everything, |_| {
            started.send(())?;
            let _ = wait.recv();
            Ok(true)
        });
        let _ = ended.send(result.is_err());
        Ok(())
    });
    tokio::select! {
        _ = request => panic!("the query cannot be through"),
        _ = running.recv() => {}
    }
    // The request is dropped by now.
    drop(given_up);
    assert!(end.await.unwrap());
    assert!(running.recv().await.is_none(), "a second email was shown");
}
