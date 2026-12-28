use super::super::tests::{TestResponse, req, route, state};
use super::super::{AppState, SESSION_COOKIE, sign_session};
use rmail_common::{acl, db, hold, imap_state};
use serde_json::{Value, json};
use std::sync::Arc;

const D: &str = "example.test";

struct Post {
    _dir: tempfile::TempDir,
    state: Arc<AppState>,
    cookie: String,
}

impl Post {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = state(&dir);
        let cookie = cookie(&state, "user");
        Self {
            _dir: dir,
            state,
            cookie,
        }
    }

    /// A message with the number as its id and date, in answer to `of`.
    fn put(&self, folder: &str, number: i64, from: &str, subject: &str, of: i64, flags: &[&str]) {
        let data = format!(
            "From: {from} <{from}@example.test>\r\nTo: x@example.test\r\nSubject: {subject}\r\n\
             Message-ID: <{number}@x>\r\nIn-Reply-To: <{of}@x>\r\n\r\ntext {number}"
        );
        imap_state::append_message_with_internal_date(
            &self.state.mail_root,
            D,
            "user",
            folder,
            data.as_bytes(),
            flags.iter().map(|flag| flag.to_string()).collect(),
            Some((number, 0)),
        )
        .unwrap();
    }

    async fn call(&self, method: &str, path: &str, body: &str, cookie: &str) -> TestResponse {
        let request = req(method, path, body.as_bytes(), Some(cookie.to_string()));
        route(request, &self.state).await
    }

    async fn get(&self, path: &str) -> Value {
        let answer = self.call("GET", path, "", &self.cookie).await;
        assert_eq!(answer.status, 200, "{path}");
        serde_json::from_slice(&answer.body).unwrap()
    }
}

fn cookie(state: &AppState, local: &str) -> String {
    let token = sign_session(state, &format!("{local}@{D}"));
    format!("{SESSION_COOKIE}={token}")
}

fn lunch() -> Post {
    let post = Post::new();
    post.put("INBOX", 1, "anna", "Lunch", 0, &["\\Seen", "\\Flagged"]);
    post.put("Sent", 2, "user", "Re: Lunch", 1, &["\\Seen"]);
    post.put("INBOX", 3, "ben", "Re: Lunch", 2, &["$Todo"]);
    post.put("INBOX", 4, "anna", "Something else", 1, &["\\Seen"]);
    post.put("Drafts", 5, "user", "Re: Lunch", 3, &["\\Draft"]);
    post
}

#[tokio::test]
async fn a_list_of_conversations_has_a_row_for_each() {
    let post = lunch();
    let list = post
        .get("/api/folders/INBOX/messages?conversations=1")
        .await;
    assert_eq!(
        (&list["total"], &list["sorting"]),
        (&json!(2), &Value::Null)
    );
    let row = &list["messages"][1];
    assert_eq!(row["uid"], 2);
    // Unread because one is, starred because another is.
    assert_eq!(row["flags"], json!(["$Todo", "\\Flagged"]));
    let of = &row["conversation"];
    assert!(of["id"].is_string());
    assert_eq!((&of["count"], &of["senders"]), (&json!(4), &json!(3)));
    assert_eq!(
        of["people"],
        json!([
            "anna <anna@example.test>",
            "user <user@example.test>",
            "ben <ben@example.test>"
        ])
    );
    assert_eq!(
        (&of["uids"], &of["unseen"], &of["flagged"]),
        (&json!([2, 1]), &json!([2]), &json!([1]))
    );
    assert_eq!(list["messages"][0]["conversation"]["count"], 1);

    let paged = post
        .get("/api/folders/INBOX/messages?conversations=1&offset=1&limit=1")
        .await;
    assert_eq!(
        (&paged["total"], &paged["messages"][0]["uid"]),
        (&json!(2), &json!(2))
    );

    // Messages, as before: without asking, in a search, and among drafts.
    for path in [
        "/api/folders/INBOX/messages",
        "/api/folders/INBOX/messages?conversations=1&q=text",
        "/api/folders/Drafts/messages?conversations=1",
    ] {
        let list = post.get(path).await;
        let messages = list["messages"].as_array().unwrap();
        assert_eq!(
            messages.len(),
            if path.contains("INBOX") { 3 } else { 1 },
            "{path}"
        );
        assert!(
            messages.iter().all(|one| one.get("conversation").is_none()),
            "{path}"
        );
    }
}

#[tokio::test]
async fn opening_a_conversation_lists_its_messages() {
    let post = lunch();
    let open = post.get("/api/folders/INBOX/messages/2/conversation").await;
    let lines = open["messages"].as_array().unwrap();
    let line = |line: &Value| {
        let text = |name: &str| line[name].as_str().unwrap().to_string();
        (text("folder"), text("snippet"))
    };
    let expected = [
        ("INBOX", "text 1"),
        ("Sent", "text 2"),
        ("INBOX", "text 3"),
        ("Drafts", "text 5"),
    ];
    let expected = expected.map(|(folder, text)| (folder.to_string(), text.to_string()));
    assert_eq!(lines.iter().map(line).collect::<Vec<_>>(), expected);
    assert_eq!(lines[0]["flags"], json!(["\\Seen", "\\Flagged"]));
    for (path, status) in [
        ("/api/folders/INBOX/messages/99/conversation", 404),
        ("/api/folders/INBOX/messages/-1/conversation", 400),
        ("/api/folders/Nowhere/messages/1/conversation", 404),
    ] {
        assert_eq!(
            post.call("GET", path, "", &post.cookie).await.status,
            status,
            "{path}"
        );
        // What is no path at all is refused before anybody is asked who they are.
        let stranger = if status == 400 { 400 } else { 401 };
        assert_eq!(
            post.call("GET", path, "", "").await.status,
            stranger,
            "{path}"
        );
    }
}

/// Whoever may read one folder learns nothing of the others.
#[tokio::test]
async fn a_shared_folder_tells_nothing_of_the_others() {
    let post = lunch();
    let state = &post.state;
    db::add_mailbox(
        &state.db_path,
        "friend@example.test",
        Some("plain:secret"),
        None,
        None,
    )
    .unwrap();
    let friend = cookie(state, "friend");
    let share = r#"{"address":"friend@example.test","access":"read"}"#;
    let shared = post
        .call("PUT", "/api/folders/INBOX/sharing", share, &post.cookie)
        .await;
    assert_eq!(shared.status, 204);
    assert!(
        acl::find_shared(
            &state.mail_root,
            &state.db_path,
            "friend@example.test",
            "user@example.test",
            "INBOX"
        )
        .unwrap()
        .is_some()
    );

    let folder = "Other%20Users%2Fuser%40example.test%2FINBOX";
    let list = format!("/api/folders/{folder}/messages?conversations=1");
    let list: Value =
        serde_json::from_slice(&post.call("GET", &list, "", &friend).await.body).unwrap();
    let of = &list["messages"][1]["conversation"];
    assert_eq!((&of["count"], &of["senders"]), (&json!(2), &json!(2)));
    let open = format!("/api/folders/{folder}/messages/2/conversation");
    let open: Value =
        serde_json::from_slice(&post.call("GET", &open, "", &friend).await.body).unwrap();
    let lines = open["messages"].as_array().unwrap();
    assert_eq!(lines.len(), 2);
    assert!(
        lines
            .iter()
            .all(|line| line["folder"] == "Other Users/user@example.test/INBOX")
    );
    // Not without the right to read it.
    let closed = "/api/folders/Other%20Users%2Fuser%40example.test%2FSent/messages/1/conversation";
    assert_eq!(post.call("GET", closed, "", &friend).await.status, 404);
}

#[tokio::test]
async fn the_choice_is_kept_with_the_account() {
    let post = Post::new();
    let shown = || async { post.get("/api/session").await["conversations"].clone() };
    assert_eq!(shown().await, true, "a new account");
    for (body, status, then) in [
        (r#"{"shown":false}"#, 204, false),
        (r#"{"shown":"yes"}"#, 400, false),
        ("", 400, false),
        (r#"{"shown":true}"#, 204, true),
    ] {
        let answer = post
            .call("PUT", "/api/conversations", body, &post.cookie)
            .await;
        assert_eq!(answer.status, status, "{body}");
        assert_eq!(shown().await, then, "{body}");
    }
    assert_eq!(
        post.call("PUT", "/api/conversations", r#"{"shown":true}"#, "")
            .await
            .status,
        401
    );
    // Saving how to write leaves it alone.
    post.call(
        "PUT",
        "/api/conversations",
        r#"{"shown":false}"#,
        &post.cookie,
    )
    .await;
    let prefs = r#"{"format":"text","language":"","undo_seconds":5,"ai_suggestions":false}"#;
    let saved = post
        .call("PUT", "/api/compose/settings", prefs, &post.cookie)
        .await;
    assert_eq!(saved.status, 200);
    assert_eq!(shown().await, false);
}

/// More than fits before the first page is shown follows by itself.
#[tokio::test]
async fn a_large_account_is_sorted_while_it_is_read() {
    let post = Post::new();
    for number in 1..=450 {
        post.put(
            "INBOX",
            number,
            "anna",
            &format!("S{}", number % 50),
            (number - 1) % 50 + 1,
            &[],
        );
    }
    let path = "/api/folders/INBOX/messages?conversations=1";
    let first = post.get(path).await;
    assert_eq!(first["sorting"], true);
    assert_eq!(first["messages"][0]["uid"], 450);
    let done = async {
        loop {
            let list = post.get(path).await;
            if list["sorting"].is_null() {
                return list;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    let list = tokio::time::timeout(std::time::Duration::from_secs(60), done)
        .await
        .unwrap();
    assert_eq!(list["total"], 50);
}

/// The copy in Sent is there from the start, though it can still be stopped.
#[tokio::test]
async fn an_answer_that_waits_to_be_sent_says_until_when() {
    let post = Post::new();
    let now = chrono::Utc::now().timestamp();
    let root = &post.state.mail_root;
    post.put("INBOX", 1, "anna", "Lunch", 0, &[]);
    // Whoever writes can choose any id for a message, and know this one.
    post.put("INBOX", now, "eve", "Re: Lunch", 1, &[]);
    post.put("Sent", now, "user", "Re: Lunch", 1, &["\\Seen"]);
    let entry = |partly_sent| hold::Held {
        user: format!("user@{D}"),
        mail_from: format!("user@{D}"),
        recipients: vec!["anna@example.test".to_string()],
        release_at: now + 600,
        partly_sent,
        ..Default::default()
    };
    let data = format!("Message-ID: <{now}@x>\r\nSubject: Re: Lunch\r\n\r\nYes.");
    let planned = async || {
        let path = "/api/folders/INBOX/messages/1/conversation";
        let lines = post.get(path).await["messages"].clone();
        let lines = lines.as_array().unwrap().iter();
        lines
            .map(|line| line["send_at"].as_i64())
            .collect::<Vec<_>>()
    };
    assert_eq!(planned().await, [None, None, None]);
    let held = hold::hold(root, entry(false), data.as_bytes()).unwrap();
    assert_eq!(planned().await, [None, None, Some(now + 600)]);
    // Too late, or stopped.
    hold::cancel(root, &held.id).unwrap();
    assert_eq!(planned().await, [None, None, None]);
    hold::hold(root, entry(true), data.as_bytes()).unwrap();
    assert_eq!(planned().await, [None, None, None]);
}
