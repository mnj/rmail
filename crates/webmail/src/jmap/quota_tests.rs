//! Quotas (RFC 9425) over the HTTP router.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, header};
use futures_util::StreamExt;
use rmail_common::http::Peer;
use rmail_common::{acl, imap_state};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::tests::{Client, FRIEND, USER, deliver, send, state};
use super::{CORE, MAIL, QUOTA, account_id};
use crate::api::{AppState, router};

const MESSAGE: &str = "Subject: hi\r\n\r\nHello.\r\n";

fn set_limit(state: &AppState, limit: Option<u64>) {
    imap_state::set_storage_quota(&state.mail_root, "example.test", "user", limit).unwrap();
}

/// What IMAP's GETQUOTA is made of.
fn in_imap(state: &AppState) -> (u64, Option<u64>) {
    imap_state::storage_quota(&state.mail_root, "example.test", "user").unwrap()
}

#[tokio::test]
async fn a_quota_has_the_numbers_of_imap() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    deliver(&state, "user", "INBOX", MESSAGE);
    // No limit: no quota, as there is no quota root in IMAP.
    let none = client.one("Quota/get", json!({"ids": null})).await;
    assert_eq!(none["list"], json!([]));
    let missing = client.one("Quota/get", json!({"ids": ["mail"]})).await;
    assert_eq!(missing["notFound"], json!(["mail"]));

    set_limit(&state, Some(1001));
    let got = client.one("Quota/get", json!({"ids": null})).await;
    assert_eq!(in_imap(&state), (MESSAGE.len() as u64, Some(1001)));
    assert_eq!(
        got["list"],
        json!([{
            "id": "mail",
            "resourceType": "octets",
            "used": MESSAGE.len(),
            "hardLimit": 1001,
            "warnLimit": 901,
            "softLimit": null,
            "scope": "account",
            "name": USER,
            "description": null,
            "types": ["Email"],
        }])
    );
    // Over the limit is told as it is.
    set_limit(&state, Some(1));
    let some = client
        .one(
            "Quota/get",
            json!({"ids": ["mail", "other", "other"], "properties": ["used", "hardLimit"]}),
        )
        .await;
    assert_eq!(
        some["list"],
        json!([{"id": "mail", "used": MESSAGE.len(), "hardLimit": 1}])
    );
    assert_eq!(some["notFound"], json!(["other"]));
    let wrong = client
        .call(json!([["Quota/get", {"properties": ["limit"]}, "a"]]))
        .await;
    assert_eq!(wrong[0][1]["type"], "invalidArguments");
}

/// Section 5.2: the changes, and only what changed of the quota.
#[tokio::test]
async fn changes_lead_to_what_changed() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let since = async |since: &str| {
        let responses = client
            .call(json!([
                ["Quota/changes", {"sinceState": since, "maxChanges": 20}, "0"],
                ["Quota/get", {
                    "#ids": {"resultOf": "0", "name": "Quota/changes", "path": "/updated"},
                    "#properties": {"resultOf": "0", "name": "Quota/changes", "path": "/updatedProperties"},
                }, "1"],
            ]))
            .await;
        let (changes, got) = (responses[0][1].clone(), responses[1][1].clone());
        assert_eq!(changes["oldState"], since);
        assert_eq!(changes["newState"], got["state"]);
        assert_eq!(changes["hasMoreChanges"], false);
        let state = got["state"].as_str().unwrap().to_string();
        let ids = |name: &str| changes[name].as_array().unwrap().len();
        let counts = [ids("created"), ids("updated"), ids("destroyed")];
        (
            state,
            counts,
            changes["updatedProperties"].clone(),
            got["list"].clone(),
        )
    };
    let unlimited = client.one("Quota/get", json!({})).await["state"].clone();
    let unlimited = unlimited.as_str().unwrap();
    // Without a limit, mail changes nothing here.
    deliver(&state, "user", "INBOX", MESSAGE);
    assert_eq!(since(unlimited).await.1, [0, 0, 0]);

    set_limit(&state, Some(1000));
    let (start, counts, ..) = since(unlimited).await;
    assert_eq!(counts, [1, 0, 0]);
    assert_eq!(since(&start).await.1, [0, 0, 0]);

    deliver(&state, "user", "INBOX", MESSAGE);
    let (used, counts, properties, list) = since(&start).await;
    assert_eq!((counts, properties), ([0, 1, 0], json!(["used"])));
    assert_eq!(list, json!([{"id": "mail", "used": 2 * MESSAGE.len()}]));

    set_limit(&state, Some(2000));
    let (_, counts, properties, list) = since(&used).await;
    assert_eq!((counts, properties), ([0, 1, 0], Value::Null));
    assert_eq!(list[0]["hardLimit"], 2000);
    assert_eq!(list[0]["name"], USER);

    set_limit(&state, None);
    assert_eq!(since(&used).await.1, [0, 0, 1]);
    assert_eq!(since(unlimited).await.1, [0, 0, 0]);

    for (args, error) in [
        (json!({"sinceState": "7"}), "cannotCalculateChanges"),
        (json!({"sinceState": "1-"}), "cannotCalculateChanges"),
        (json!({"sinceState": "+1-2"}), "cannotCalculateChanges"),
        (json!({"sinceState": "1-2-3"}), "cannotCalculateChanges"),
        (
            json!({"sinceState": "99999999999999999999-1"}),
            "cannotCalculateChanges",
        ),
        (json!({}), "invalidArguments"),
        (
            json!({"sinceState": "none", "maxChanges": 0}),
            "invalidArguments",
        ),
    ] {
        let responses = client.call(json!([["Quota/changes", args, "a"]])).await;
        assert_eq!(responses[0][1]["type"], error, "{args}");
    }
}

#[tokio::test]
async fn queries_find_the_quota() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let everything = client.one("Quota/query", json!({})).await;
    assert_eq!(everything["ids"], json!([]));
    let unlimited = everything["queryState"].clone();
    set_limit(&state, Some(1000));
    for (filter, found) in [
        (json!(null), true),
        (json!({}), true),
        (json!({"name": "user@"}), true),
        (json!({"name": "friend"}), false),
        (
            json!({"scope": "account", "resourceType": "octets", "type": "Email"}),
            true,
        ),
        (json!({"scope": "acc"}), false),
        (json!({"resourceType": "count"}), false),
        (json!({"type": "Mail"}), false),
        (
            json!({"operator": "NOT", "conditions": [{"scope": "domain"}, {"scope": "global"}]}),
            true,
        ),
    ] {
        let args = json!({
            "filter": filter,
            "sort": [{"property": "name"}, {"property": "used", "isAscending": false}],
            "calculateTotal": true,
        });
        let responses = client
            .call(json!([
                ["Quota/query", args, "0"],
                ["Quota/get", {"#ids": {"resultOf": "0", "name": "Quota/query", "path": "/ids"}}, "1"],
                ["Quota/queryChanges", {"filter": filter, "sinceQueryState": unlimited, "calculateTotal": true}, "2"],
            ]))
            .await;
        let query = &responses[0][1];
        assert_eq!(query["total"], usize::from(found), "{filter}");
        assert_eq!(query["canCalculateChanges"], true);
        let list = responses[1][1]["list"].as_array().unwrap();
        assert_eq!(list.len(), usize::from(found));
        let changes = &responses[2][1];
        assert_eq!(changes["newQueryState"], query["queryState"]);
        assert_eq!(changes["removed"], json!([]));
        assert_eq!(changes["total"], usize::from(found));
        let added = match found {
            true => json!([{"id": "mail", "index": 0}]),
            false => json!([]),
        };
        assert_eq!(changes["added"], added, "{filter}");
    }
    // More mail changes no query; a limit that is gone does.
    let limited = client.one("Quota/query", json!({})).await["queryState"].clone();
    deliver(&state, "user", "INBOX", MESSAGE);
    let same = client
        .one("Quota/queryChanges", json!({"sinceQueryState": limited}))
        .await;
    assert_eq!((&same["added"], &same["removed"]), (&json!([]), &json!([])));
    set_limit(&state, None);
    let gone = client
        .one("Quota/queryChanges", json!({"sinceQueryState": limited}))
        .await;
    assert_eq!(gone["removed"], json!(["mail"]));

    for (method, args, error) in [
        ("query", json!({"filter": {"used": 1}}), "invalidArguments"),
        (
            "query",
            json!({"filter": {"id": "mail"}}),
            "unsupportedFilter",
        ),
        (
            "query",
            json!({"sort": [{"property": "hardLimit"}]}),
            "unsupportedSort",
        ),
        ("query", json!({"sort": "name"}), "invalidArguments"),
        ("queryChanges", json!({}), "invalidArguments"),
        (
            "queryChanges",
            json!({"sinceQueryState": "5"}),
            "cannotCalculateChanges",
        ),
        (
            "queryChanges",
            json!({"sinceQueryState": limited, "maxChanges": 0}),
            "tooManyChanges",
        ),
    ] {
        let responses = client
            .call(json!([[format!("Quota/{method}"), args, "a"]]))
            .await;
        assert_eq!(responses[0][1]["type"], error, "{method} {args}");
    }
}

#[tokio::test]
async fn a_quota_is_only_for_its_user_and_with_the_capabilities() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    set_limit(&state, Some(1000));
    let inbox = imap_state::find_folder(&state.mail_root, "example.test", "user", "INBOX")
        .unwrap()
        .unwrap();
    acl::set_rights(
        &state.db_path,
        USER,
        &inbox.mailbox_id,
        FRIEND,
        acl::Rights::ALL,
    )
    .unwrap();
    let shared = account_id(USER);
    let auth = Client::new(&state, FRIEND).auth;
    let (_, _, body) = send(&state, "GET", "/jmap/session", Some(&auth), Vec::new()).await;
    let session: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(session["capabilities"][QUOTA], json!({}));
    assert_eq!(session["primaryAccounts"][QUOTA], account_id(FRIEND));
    let capabilities =
        |account: &str| session["accounts"][account]["accountCapabilities"][QUOTA].clone();
    assert_eq!(capabilities(&account_id(FRIEND)), json!({}));
    assert_eq!(capabilities(&shared), Value::Null);
    let friend = Client::new(&state, FRIEND);
    let responses = friend
        .call(json!([
            ["Quota/get", {"accountId": shared}, "a"],
            ["Quota/changes", {"accountId": shared, "sinceState": "none"}, "b"],
            ["Quota/query", {"accountId": shared}, "c"],
            ["Quota/queryChanges", {"accountId": shared, "sinceQueryState": "none"}, "d"],
            ["Quota/get", {}, "e"],
        ]))
        .await;
    for response in &responses[..4] {
        assert_eq!(response[1]["type"], "accountNotSupportedByMethod");
    }
    assert_eq!(responses[4][1]["list"], json!([]));

    let get = async |using: &[&str]| {
        let calls = json!([["Quota/get", {}, "a"], ["Quota/query", {}, "b"]]);
        let body = json!({"using": using, "methodCalls": calls}).to_string();
        let auth = Client::new(&state, USER).auth;
        let (_, _, body) = send(&state, "POST", "/jmap/api/", Some(&auth), body.into()).await;
        let response: Value = serde_json::from_slice(&body).unwrap();
        response["methodResponses"].clone()
    };
    assert_eq!(get(&[CORE, MAIL]).await[0][1]["type"], "unknownMethod");
    // The limit is for emails, and without mail the client knows of none.
    let without_mail = get(&[CORE, QUOTA]).await;
    assert_eq!(without_mail[0][1]["list"], json!([]));
    assert_eq!(without_mail[1][1]["ids"], json!([]));
    assert_eq!(
        get(&[MAIL, QUOTA]).await[0][1]["list"][0]["types"],
        json!(["Email"])
    );
}

/// The `changed` of the next StateChange, if one comes within some polls.
async fn next_change(events: &mut (impl StreamExt<Item = String> + Unpin)) -> Option<Value> {
    let next = async {
        loop {
            let event = events.next().await?;
            if let Some(data) = event.lines().find_map(|line| line.strip_prefix("data: ")) {
                let change: Value = serde_json::from_str(data).unwrap();
                return Some(change["changed"].clone());
            }
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), next).await;
    waited.ok().flatten()
}

async fn listen(state: &Arc<AppState>, types: &str) -> impl StreamExt<Item = String> + Unpin {
    let mut request = Request::builder()
        .uri(format!(
            "/jmap/eventsource/?types={types}&closeafter=no&ping=0"
        ))
        .header(header::AUTHORIZATION, Client::new(state, USER).auth)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(Peer(Some("192.0.2.1:40000".parse().unwrap())));
    let response = router(state.clone()).oneshot(request).await.unwrap();
    let stream = response.into_body().into_data_stream();
    Box::pin(stream.map(|chunk| String::from_utf8(chunk.unwrap().to_vec()).unwrap()))
}

#[tokio::test(start_paused = true)]
async fn push_tells_when_the_quota_changes() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let own = account_id(USER);
    let quota_state = async || client.one("Quota/get", json!({})).await["state"].clone();
    let mut quota = listen(&state, "Quota").await;
    let mut email = listen(&state, "Email").await;
    let mut both = listen(&state, "Quota,Email").await;

    // Another limit is no change of the mail.
    set_limit(&state, Some(1000));
    let limited = json!({&own: {"Quota": quota_state().await}});
    assert_eq!(next_change(&mut quota).await, Some(limited.clone()));
    assert_eq!(next_change(&mut both).await, Some(limited));
    assert_eq!(next_change(&mut email).await, None);

    deliver(&state, "user", "INBOX", MESSAGE);
    let used = quota_state().await;
    assert_eq!(
        next_change(&mut quota).await,
        Some(json!({&own: {"Quota": used}}))
    );
    let change = next_change(&mut both).await.unwrap();
    assert_eq!(change[&own]["Quota"], used);
    let mail_state = change[&own]["Email"].clone();
    assert!(mail_state.is_string());
    assert_eq!(
        next_change(&mut email).await,
        Some(json!({&own: {"Email": mail_state}}))
    );

    // Reading a message changes no quota.
    let id = client.one("Email/query", json!({})).await["ids"][0].clone();
    let id = id.as_str().unwrap();
    client
        .one(
            "Email/set",
            json!({"update": {id: {"keywords/$seen": true}}}),
        )
        .await;
    assert!(next_change(&mut email).await.is_some());
    assert_eq!(next_change(&mut quota).await, None);
}
