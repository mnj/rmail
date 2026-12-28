//! Blob management (RFC 9404) over the HTTP router.

use std::path::PathBuf;
use std::sync::Arc;

use rmail_common::{acl, imap_state};
use serde_json::{Value, json};

use super::tests::{Client, FRIEND, USER, deliver, send, state};
use super::{BLOB, CORE, MAIL, account_id, max_size_upload};
use crate::api::AppState;

/// The error or arguments of each response.
fn results(responses: &[Value]) -> Vec<Value> {
    responses
        .iter()
        .map(|response| response[1].clone())
        .collect()
}

fn text(data: &str) -> Value {
    json!({"data": [{"data:asText": data}]})
}

/// The files of a user's uploads.
fn stored(state: &AppState, local: &str) -> usize {
    let account = imap_state::account_maildir(&state.mail_root, "example.test", local);
    let dir: PathBuf = account.parent().unwrap().join("jmap-uploads");
    std::fs::read_dir(dir).map_or(0, |entries| entries.count())
}

async fn upload_text(client: &Client, data: &str) -> String {
    let made = client
        .one("Blob/upload", json!({"create": {"b": text(data)}}))
        .await;
    made["created"]["b"]["id"].as_str().unwrap().to_string()
}

/// Any request, with its own `using`; returns the status and the response.
async fn request(state: &Arc<AppState>, using: &[&str], calls: Value) -> (u16, Value) {
    let body = json!({"using": using, "methodCalls": calls}).to_string();
    let auth = Client::new(state, USER).auth;
    let (status, _, body) = send(state, "POST", "/jmap/api/", Some(&auth), body.into_bytes()).await;
    (status, serde_json::from_slice(&body).unwrap())
}

const PLAN: &str = "From: a@example.test\r\nSubject: plan\r\nMIME-Version: 1.0\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n\
    See the plan.\r\n--b\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\
    Content-Disposition: attachment; filename=plan.pdf\r\n\r\nJVBERi0xLjQ=\r\n--b--\r\n";

#[tokio::test]
async fn the_capability_has_the_limits_and_is_needed() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let auth = Client::new(&state, USER).auth;
    let (_, _, body) = send(&state, "GET", "/jmap/session", Some(&auth), Vec::new()).await;
    let session: Value = serde_json::from_slice(&body).unwrap();
    let own = account_id(USER);
    assert_eq!(session["capabilities"][BLOB], json!({}));
    assert_eq!(session["primaryAccounts"][BLOB], own);
    assert_eq!(
        session["accounts"][&own]["accountCapabilities"][BLOB],
        json!({
            "maxSizeBlobSet": session["capabilities"][CORE]["maxSizeUpload"],
            "maxDataSources": 64,
            "supportedTypeNames": ["Mailbox", "Thread", "Email"],
            "supportedDigestAlgorithms": ["sha-256", "sha"],
        })
    );
    let (status, response) = request(
        &state,
        &[CORE, MAIL],
        json!([
            ["Blob/upload", {"create": {"b": text("x")}}, "a"],
            ["Blob/get", {"ids": []}, "b"],
            ["Blob/lookup", {"typeNames": ["Email"], "ids": []}, "c"],
        ]),
    )
    .await;
    assert_eq!(status, 200);
    for result in results(response["methodResponses"].as_array().unwrap()) {
        assert_eq!(result, json!({"type": "unknownMethod"}));
    }
    assert_eq!(stored(&state, "user"), 0);
}

/// Section 4.1.2: a blob put together from text, base64 and ranges of another.
#[tokio::test]
async fn the_upload_examples_of_the_rfc() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let responses = client
        .call(json!([
            ["Blob/upload", {"create": {"b4": text("The quick brown fox jumped over the lazy dog.")}}, "S4"],
            ["Blob/upload", {"create": {"cat": {"data": [
                {"data:asText": "How"},
                {"blobId": "#b4", "length": 7, "offset": 3},
                {"data:asText": "was t"},
                {"blobId": "#b4", "length": 1, "offset": 1},
                {"data:asBase64": "YXQ/"},
            ]}}}, "CAT"],
            ["Blob/get", {"properties": ["data:asText", "size"], "ids": ["#cat"]}, "G4"],
        ]))
        .await;
    let [b4, cat, got] = &results(&responses)[..] else {
        panic!("{responses:?}")
    };
    assert_eq!(b4["accountId"], account_id(USER));
    assert_eq!(b4["created"]["b4"]["size"], 45);
    assert_eq!(b4["created"]["b4"]["type"], "application/octet-stream");
    assert_eq!(b4["notCreated"], Value::Null);
    assert_eq!(cat["created"]["cat"]["size"], 19);
    assert_eq!(
        *got,
        json!({
            "accountId": account_id(USER),
            "list": [{
                "id": cat["created"]["cat"]["id"],
                "data:asText": "How quick was that?",
                "size": 19,
            }],
            "notFound": [],
        })
    );

    // Section 4.1.1, an image, here only its signature; and the empty blob.
    let made = client
        .one(
            "Blob/upload",
            json!({"create": {
                "1": {"data": [{"data:asBase64": "iVBORw0KGgo="}], "type": "image/png"},
                "2": {"data": [], "type": null},
            }}),
        )
        .await;
    assert_eq!(made["created"]["1"]["type"], "image/png");
    assert_eq!(made["created"]["1"]["size"], 8);
    assert_eq!(made["created"]["2"]["size"], 0);
    // The same blob over HTTP, with its type.
    let id = made["created"]["1"]["id"].as_str().unwrap();
    let path = format!("/jmap/download/{}/{id}/a.png", account_id(USER));
    let auth = Client::new(&state, USER).auth;
    let (status, headers, body) = send(&state, "GET", &path, Some(&auth), Vec::new()).await;
    assert_eq!((status, &body[..]), (200, &b"\x89PNG\r\n\x1a\n"[..]));
    assert!(headers.contains(&("content-type".to_string(), "image/png".to_string())));
}

/// Section 4.2.1 and 4.2.2.
#[tokio::test]
async fn the_get_examples_of_the_rfc() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let fox = upload_text(&client, "The quick brown fox jumped over the lazy dog.").await;
    let got = client
        .one(
            "Blob/get",
            json!({"ids": [&fox, "not-a-blob"], "properties": ["data:asText", "digest:sha", "size"]}),
        )
        .await;
    assert_eq!(
        got["list"],
        json!([{
            "id": &fox,
            "data:asText": "The quick brown fox jumped over the lazy dog.",
            "digest:sha": "wIVPufsDxBzOOALLDSIFKebu+U4=",
            "size": 45,
        }])
    );
    assert_eq!(got["notFound"], json!(["not-a-blob"]));
    let ranged = json!([{
        "id": &fox,
        "data:asText": "quick bro",
        "digest:sha": "QiRAPtfyX8K6tm1iOAtZ87Xj3Ww=",
        "digest:sha-256": "gdg9INW7lwHK6OQ9u0dwDz2ZY/gubi0En0xlFpKt0OA=",
        "size": 45,
    }]);
    let mut args = json!({
        "ids": [&fox],
        "properties": ["data:asText", "digest:sha", "digest:sha-256", "size"],
        "offset": 4,
        "length": 9,
    });
    assert_eq!(client.one("Blob/get", args.clone()).await["list"], ranged);
    // The digests are the same when the data is not asked for.
    args["properties"] = json!(["digest:sha", "digest:sha-256"]);
    let digests = client.one("Blob/get", args).await;
    for digest in ["digest:sha", "digest:sha-256"] {
        assert_eq!(digests["list"][0][digest], ranged[0][digest]);
    }
    assert_eq!(digests["list"][0].as_object().unwrap().len(), 3);

    let broken = "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wZWQgb3ZlciB0aGUggYEgZG9nLg==";
    let responses = client
        .call(json!([
            ["Blob/upload", {"create": {
                "b1": {"data": [{"data:asBase64": broken}]},
                "b2": {"data": [{"data:asText": "hello world"}], "type": "text/plain"},
            }}, "S1"],
            ["Blob/get", {"ids": ["#b1", "#b2"]}, "G1"],
            ["Blob/get", {"ids": ["#b1", "#b2"], "properties": ["data:asText", "size"]}, "G2"],
            ["Blob/get", {"ids": ["#b1", "#b2"], "properties": ["data:asBase64", "size"]}, "G3"],
            ["Blob/get", {"ids": ["#b1", "#b2"], "offset": 0, "length": 5}, "G4"],
            ["Blob/get", {"ids": ["#b1", "#b2"], "offset": 20, "length": 100}, "G5"],
        ]))
        .await;
    let created = &responses[0][1]["created"];
    let (b1, b2) = (&created["b1"]["id"], &created["b2"]["id"]);
    let expected = [
        json!([
            {"id": b1, "isEncodingProblem": true, "data:asBase64": broken, "size": 43},
            {"id": b2, "data:asText": "hello world", "size": 11},
        ]),
        json!([
            {"id": b1, "isEncodingProblem": true, "data:asText": null, "size": 43},
            {"id": b2, "data:asText": "hello world", "size": 11},
        ]),
        json!([
            {"id": b1, "data:asBase64": broken, "size": 43},
            {"id": b2, "data:asBase64": "aGVsbG8gd29ybGQ=", "size": 11},
        ]),
        json!([
            {"id": b1, "data:asText": "The q", "size": 43},
            {"id": b2, "data:asText": "hello", "size": 11},
        ]),
        json!([
            {"id": b1, "isTruncated": true, "isEncodingProblem": true,
             "data:asBase64": "anVtcGVkIG92ZXIgdGhlIIGBIGRvZy4=", "size": 43},
            {"id": b2, "isTruncated": true, "data:asText": "", "size": 11},
        ]),
    ];
    for (response, expected) in responses[1..].iter().zip(expected) {
        assert_eq!(response[1]["list"], expected, "{}", response[2]);
    }
}

#[tokio::test]
async fn ranges_end_with_the_blob() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let id = upload_text(&client, "grün").await;
    let huge = (1u64 << 53) - 1;
    for (offset, length, expected) in [
        (json!(5), json!(null), json!({"data:asText": ""})),
        (json!(5), json!(0), json!({"data:asText": ""})),
        (
            json!(6),
            json!(null),
            json!({"data:asText": "", "isTruncated": true}),
        ),
        (
            json!(huge),
            json!(huge),
            json!({"data:asText": "", "isTruncated": true}),
        ),
        (json!(null), json!(5), json!({"data:asText": "grün"})),
        // The middle of a character.
        (
            json!(3),
            json!(1),
            json!({"data:asBase64": "vA==", "isEncodingProblem": true}),
        ),
    ] {
        let args =
            json!({"ids": [&id], "properties": ["data"], "offset": offset, "length": length});
        let mut got = client.one("Blob/get", args).await["list"][0].clone();
        got.as_object_mut().unwrap().remove("id");
        assert_eq!(got, expected, "{offset} {length}");
    }
    for args in [
        json!({"ids": null}),
        json!({"ids": [&id], "offset": -1}),
        json!({"ids": [&id], "length": "1"}),
        json!({"ids": [&id], "properties": ["digest:md5"]}),
        json!({"ids": [&id], "properties": ["digest:"]}),
        json!({"ids": [&id], "properties": ["type"]}),
    ] {
        let responses = client.call(json!([["Blob/get", args, "a"]])).await;
        assert_eq!(responses[0][1]["type"], "invalidArguments", "{args}");
    }
}

#[tokio::test]
async fn what_is_wrong_is_not_created_and_leaves_nothing() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let hello = upload_text(&client, "hello").await;
    let before = stored(&state, "user");
    let source = |source: Value| json!({"data": [{"data:asText": "a"}, source]});
    let one = json!({"data:asText": "a"});
    let mut wrong = vec![
        (json!("text"), "invalidProperties"),
        (json!({}), "invalidProperties"),
        (json!({"data": null}), "invalidProperties"),
        (json!({"data": {"data:asText": "a"}}), "invalidProperties"),
        (json!({"data": [], "type": 1}), "invalidProperties"),
        (json!({"data": [], "size": 0}), "invalidProperties"),
        (json!({"data": vec![&one; 65]}), "invalidProperties"),
        (source(json!({"blobId": "#nothing"})), "blobNotFound"),
        (source(json!({"blobId": "not-a-blob"})), "blobNotFound"),
        (source(json!({"blobId": "U../../mail"})), "blobNotFound"),
    ];
    for bad in [
        json!("a"),
        json!({}),
        json!({"data:asText": 1}),
        json!({"data:asText": "a", "data:asBase64": "YQ=="}),
        json!({"data:asText": "a", "blobId": &hello}),
        json!({"data:asText": "a", "offset": 0}),
        json!({"data:asText": "a", "url": "x"}),
        json!({"data:asBase64": "YQ"}),
        json!({"data:asBase64": "Y Q=="}),
        json!({"data:asBase64": "Y\u{e9}=="}),
        json!({"blobId": &hello, "offset": 6}),
        json!({"blobId": &hello, "offset": 1, "length": 5}),
        json!({"blobId": &hello, "length": (1u64 << 53) - 1}),
        json!({"blobId": &hello, "offset": -1}),
        json!({"blobId": 5}),
    ] {
        wrong.push((source(bad), "invalidProperties"));
    }
    let mut create = serde_json::Map::new();
    for (index, (object, _)) in wrong.iter().enumerate() {
        create.insert(index.to_string(), object.clone());
    }
    // Next to them, the most sources there may be, and a range up to the end.
    let mut most = vec![one; 63];
    most.push(json!({"blobId": &hello, "offset": 1, "length": 4}));
    create.insert("good".to_string(), json!({"data": most, "type": "no type"}));
    let made = client.one("Blob/upload", json!({"create": create})).await;
    for (index, (object, error)) in wrong.iter().enumerate() {
        let refused = &made["notCreated"][index.to_string()];
        assert_eq!(refused["type"], *error, "{object}: {refused}");
    }
    assert_eq!(made["created"].as_object().unwrap().len(), 1, "{made}");
    assert_eq!(made["created"]["good"]["size"], 67);
    // As at the upload address, a type that is none is not kept.
    assert_eq!(made["created"]["good"]["type"], "application/octet-stream");
    assert_eq!(stored(&state, "user"), before + 2);
    let responses = client.call(json!([["Blob/upload", {}, "a"]])).await;
    assert_eq!(responses[0][1]["type"], "invalidArguments");
}

#[tokio::test]
async fn one_request_can_only_do_so_much() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let blobs = |count: usize| {
        let create = (0..count)
            .map(|n| (n.to_string(), json!({"data": []})))
            .collect::<serde_json::Map<_, _>>();
        json!({"create": create})
    };
    let responses = client
        .call(json!([
            ["Blob/upload", blobs(1001), "a"],
            ["Blob/upload", blobs(1000), "b"],
            ["Blob/upload", blobs(1), "c"],
        ]))
        .await;
    let [many, most, more] = &results(&responses)[..] else {
        panic!()
    };
    assert_eq!(many["type"], "requestTooLarge");
    assert_eq!(most["created"].as_object().unwrap().len(), 1000);
    assert_eq!(more["notCreated"]["0"]["type"], "rateLimit");
    // The next request may again.
    let made = client.one("Blob/upload", blobs(1)).await;
    assert_eq!(made["created"]["0"]["size"], 0);

    // Looking for blobs counts, whether there are any or not.
    let ids = (0..1000).map(|n| format!("x{n}")).collect::<Vec<_>>();
    let responses = client
        .call(json!(vec![json!(["Blob/get", {"ids": ids}, "a"]); 5]))
        .await;
    assert_eq!(responses[3][1]["notFound"].as_array().unwrap().len(), 1000);
    assert_eq!(responses[4][1]["type"], "requestTooLarge");

    // So does the data in the response, as it is written there.
    let megabytes = 4 * 1024 * 1024;
    let zeros = upload_text(&client, &"\0".repeat(1024 * 1024)).await;
    let made = client
        .one(
            "Blob/upload",
            json!({"create": {"z": {"data": vec![json!({"blobId": zeros}); 4]}}}),
        )
        .await;
    let z = &made["created"]["z"];
    assert_eq!(z["size"], megabytes);
    let get =
        |property: &str| json!(["Blob/get", {"ids": [z["id"]], "properties": [property]}, "a"]);
    let responses = client
        .call(json!([
            get("data:asBase64"),
            get("data:asText"),
            get("data:asBase64"),
            get("size")
        ]))
        .await;
    let kinds = responses
        .iter()
        .map(|response| response[1]["type"].as_str().unwrap_or("fine"))
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        ["fine", "requestTooLarge", "requestTooLarge", "fine"]
    );

    // Nor does a blob grow beyond the largest upload, or the disk fill up.
    let before = stored(&state, "user");
    let copies = max_size_upload() / megabytes + 1;
    let copy = json!({"data": vec![json!({"blobId": z["id"]}); copies]});
    let whole = json!({"data": vec![json!({"blobId": z["id"]}); copies - 1]});
    let made = client
        .one(
            "Blob/upload",
            json!({"create": {"1": whole, "2": copy, "3": whole}}),
        )
        .await;
    assert!(made["created"]["1"].is_object());
    assert_eq!(made["notCreated"]["2"]["type"], "tooLarge");
    assert_eq!(made["notCreated"]["3"]["type"], "rateLimit");
    assert_eq!(stored(&state, "user"), before + 2);
}

#[tokio::test]
async fn messages_and_their_parts_are_blobs() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    imap_state::create_folder(&state.mail_root, "example.test", "user", "Plans").unwrap();
    deliver(&state, "user", "INBOX", PLAN);
    let (inbox, plans) = (
        client.mailbox_id(&account_id(USER), "inbox").await,
        client.mailbox_id(&account_id(USER), "Plans").await,
    );
    let found = client.one("Email/query", json!({})).await;
    let id = found["ids"][0].as_str().unwrap().to_string();
    client
        .one(
            "Email/set",
            json!({"update": {&id: {format!("mailboxIds/{plans}"): true}}}),
        )
        .await;

    // Result references lead from an email to its blobs, and back.
    let responses = client
        .call(json!([
            ["Email/get", {"ids": [&id], "properties": ["blobId", "threadId", "attachments"]}, "0"],
            ["Blob/get", {
                "#ids": {"resultOf": "0", "name": "Email/get", "path": "/list/*/attachments/*/blobId"},
                "properties": ["data", "size"],
            }, "1"],
            ["Blob/get", {
                "#ids": {"resultOf": "0", "name": "Email/get", "path": "/list/*/blobId"},
                "offset": 6, "length": 14,
            }, "2"],
            ["Blob/lookup", {
                "typeNames": ["Mailbox", "Thread", "Email"],
                "#ids": {"resultOf": "1", "name": "Blob/get", "path": "/list/*/id"},
            }, "3"],
            ["Mailbox/get", {
                "#ids": {"resultOf": "3", "name": "Blob/lookup", "path": "/list/*/matchedIds/Mailbox"},
                "properties": ["name"],
            }, "4"],
        ]))
        .await;
    let [email, part, message, lookup, mailboxes] = &results(&responses)[..] else {
        panic!()
    };
    assert_eq!(part["list"][0]["data:asText"], "%PDF-1.4", "{part}");
    assert_eq!(part["list"][0]["size"], 8);
    assert_eq!(message["list"][0]["data:asText"], "a@example.test");
    assert_eq!(message["list"][0]["size"], PLAN.len());
    let mut both = [inbox, plans];
    both.sort();
    let matched = json!({
        "Mailbox": both,
        "Thread": [email["list"][0]["threadId"]],
        "Email": [&id],
    });
    assert_eq!(lookup["list"][0]["matchedIds"], matched);
    assert_eq!(mailboxes["list"].as_array().unwrap().len(), 2);

    // A new message from pieces of an old one.
    let subject = PLAN.find("plan").unwrap();
    let responses = client
        .call(json!([
            ["Blob/upload", {"create": {"m": {"type": "message/rfc822", "data": [
                {"blobId": &id, "length": subject},
                {"data:asText": "new "},
                {"blobId": &id, "offset": subject},
            ]}}}, "0"],
            ["Email/import", {"emails": {"e": {"blobId": "#m", "mailboxIds": {&both[0]: true}}}}, "1"],
            ["Email/get", {"ids": ["#e"], "properties": ["subject"]}, "2"],
            // What was uploaded is in nothing.
            ["Blob/lookup", {"typeNames": ["Email", "Email"], "ids": ["#m"]}, "3"],
        ]))
        .await;
    assert_eq!(
        responses[2][1]["list"][0]["subject"], "new plan",
        "{responses:?}"
    );
    assert_eq!(
        responses[3][1]["list"][0]["matchedIds"],
        json!({"Email": []})
    );
}

#[tokio::test]
async fn lookups_know_their_types() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    deliver(&state, "user", "INBOX", PLAN);
    let client = Client::new(&state, USER);
    let found = client.one("Email/query", json!({})).await;
    let id = found["ids"][0].as_str().unwrap();
    // A part there is, and ones there are not.
    let ids = json!([
        format!("{id}_2"),
        format!("{id}_9"),
        format!("{id}_"),
        "not-a-blob",
        "U0"
    ]);
    let looked = client
        .one("Blob/lookup", json!({"typeNames": ["Email"], "ids": ids}))
        .await;
    let matched = looked["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|info| info["matchedIds"]["Email"].clone())
        .collect::<Vec<_>>();
    assert_eq!(
        matched,
        [json!([id]), json!([]), json!([]), json!([]), json!([])]
    );
    assert_eq!(looked["list"][3]["id"], "not-a-blob");

    let lookup = |types: Value| json!([["Blob/lookup", {"typeNames": types, "ids": [id]}, "a"]]);
    for (types, error) in [
        (json!(["Email", "Calendar"]), "unknownDataType"),
        (json!(["Nothing"]), "unknownDataType"),
        (json!([1]), "invalidArguments"),
        (json!(null), "invalidArguments"),
    ] {
        let responses = client.call(lookup(types)).await;
        assert_eq!(responses[0][1]["type"], error);
    }
    // Its capability is needed, too.
    let (_, response) = request(&state, &[CORE, BLOB], lookup(json!(["Email"]))).await;
    assert_eq!(response["methodResponses"][0][1]["type"], "unknownDataType");
}

/// Blobs of others look like ones that do not exist, in every method.
#[tokio::test]
async fn blobs_of_others_are_not_there() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    imap_state::create_folder(&state.mail_root, "example.test", "friend", "Team").unwrap();
    for folder in ["Team", "INBOX"] {
        deliver(&state, "friend", folder, PLAN);
    }
    let email = |folder: &str| {
        let folder =
            imap_state::load_folder(&state.mail_root, "example.test", "friend", folder).unwrap();
        folder.1[0].email_id.clone()
    };
    let (shared, private) = (email("Team"), email("INBOX"));
    let (user, friend) = (Client::new(&state, USER), Client::new(&state, FRIEND));
    let uploaded = upload_text(&friend, "Secret.").await;
    let team = imap_state::find_folder(&state.mail_root, "example.test", "friend", "Team")
        .unwrap()
        .unwrap()
        .mailbox_id;

    // All that is said of `id` in `account`, with the id itself taken out.
    let said = async |account: &str, id: &str| {
        let responses = user
            .call(json!([
                ["Blob/get", {"accountId": account, "ids": [id], "properties": ["size", "digest:sha"]}, "a"],
                ["Blob/lookup", {"accountId": account, "ids": [id], "typeNames": ["Mailbox", "Thread", "Email"]}, "b"],
                ["Blob/upload", {"accountId": account, "create": {"c": {"data": [{"blobId": id}]}}}, "c"],
            ]))
            .await;
        json!(responses).to_string().replace(id, "ID")
    };
    let (own, other) = (account_id(USER), account_id(FRIEND));
    // Nothing is shared yet, so there is no such account.
    let responses = user
        .call(json!([
            ["Blob/get", {"accountId": other, "ids": [&uploaded]}, "a"],
            ["Blob/lookup", {"accountId": other, "ids": [&private], "typeNames": ["Email"]}, "b"],
            ["Blob/upload", {"accountId": other, "create": {"c": {"data": []}}}, "c"],
        ]))
        .await;
    for result in results(&responses) {
        assert_eq!(result, json!({"type": "accountNotFound"}));
    }

    acl::set_rights(
        &state.db_path,
        FRIEND,
        &team,
        USER,
        acl::Rights::parse("lr").unwrap(),
    )
    .unwrap();
    for account in [&own, &other] {
        let made_up_upload = said(account, &format!("U{:024x}", 7)).await;
        assert!(made_up_upload.contains("blobNotFound"));
        assert_eq!(said(account, &uploaded).await, made_up_upload);
        let made_up = said(account, "Mdoesnotexist").await;
        assert_eq!(made_up, made_up_upload);
        assert_eq!(said(account, &private).await, made_up);
        assert_eq!(said(account, &format!("{private}_2")).await, made_up);
    }
    assert!(said(&own, &shared).await.contains("blobNotFound"));

    // What is shared is there, and becomes the user's own when copied.
    let responses = user
        .call(json!([
            ["Blob/lookup", {"accountId": other, "ids": [&shared], "typeNames": ["Mailbox", "Email"]}, "a"],
            ["Blob/upload", {"accountId": other, "create": {"c": {"data": [{"blobId": format!("{shared}_2")}]}}}, "b"],
            ["Blob/get", {"accountId": own, "ids": ["#c"], "properties": ["data"]}, "c"],
        ]))
        .await;
    assert_eq!(
        responses[0][1]["list"][0]["matchedIds"],
        json!({"Mailbox": [team], "Email": [shared]})
    );
    assert_eq!(responses[2][1]["list"][0]["data:asText"], "%PDF-1.4");
    let copy = responses[1][1]["created"]["c"]["id"].clone();
    let hidden = friend.one("Blob/get", json!({"ids": [&copy]})).await;
    assert_eq!(hidden["notFound"], json!([copy]));
}

/// Put an upload of `size` bytes there that takes no space on the disk.
fn add_sparse(dir: &std::path::Path, n: u64, size: u64) {
    let file = std::fs::File::create(dir.join(format!("U{n:024x}"))).unwrap();
    file.set_len(size).unwrap();
}

async fn upload_file(state: &Arc<AppState>, bytes: Vec<u8>) -> String {
    let auth = Client::new(state, USER).auth;
    let path = format!("/jmap/upload/{}/", account_id(USER));
    let (status, _, body) = send(state, "POST", &path, Some(&auth), bytes).await;
    assert_eq!(status, 201);
    let made = serde_json::from_slice::<Value>(&body).unwrap();
    made["blobId"].as_str().unwrap().to_string()
}

fn uploads(state: &AppState) -> PathBuf {
    imap_state::account_maildir(&state.mail_root, "example.test", "user")
        .parent()
        .unwrap()
        .join("jmap-uploads")
}

/// An app moves a mailbox: it uploads all messages, then imports them.
#[tokio::test]
async fn hundreds_of_messages_wait_for_their_import() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let first = upload_file(&state, b"Subject: first\r\n\r\nText.\r\n".to_vec()).await;
    for n in 0..700 {
        add_sparse(&uploads(&state), n, 500 * 1024);
    }
    let last = upload_file(&state, b"Subject: last\r\n\r\nText.\r\n".to_vec()).await;
    let inbox = client.mailbox_id(&account_id(USER), "inbox").await;
    let email = |blob: &str| json!({"blobId": blob, "mailboxIds": {&inbox: true}});
    let done = client
        .one(
            "Email/import",
            json!({"emails": {"first": email(&first), "last": email(&last)}}),
        )
        .await;
    assert_eq!(done["created"].as_object().unwrap().len(), 2, "{done}");
    let kept = std::fs::read_dir(uploads(&state)).unwrap().count();
    assert_eq!(kept, 700 + 2 * 2);
}

/// Also when many come at once, and what was just added stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_take_up_no_more_than_the_limit() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let limit = super::blob::max_uploads_bytes();
    assert!(limit >= 1024 * 1024 * 1024);
    assert!(limit >= max_size_upload() as u64 * 8);
    let used = || {
        std::fs::read_dir(uploads(&state))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| !entry.file_name().to_string_lossy().ends_with(".type"))
            .map(|entry| entry.metadata().unwrap().len())
            .sum::<u64>()
    };
    std::fs::create_dir_all(uploads(&state)).unwrap();
    let old = 64;
    for n in 0..old {
        add_sparse(&uploads(&state), n, limit / old);
    }
    let before = used();
    let new = upload_file(&state, vec![b'x'; 1024 * 1024]).await;
    assert!(uploads(&state).join(&new).exists());
    assert_eq!(used(), before - limit / old + 1024 * 1024);

    let mut at_once = Vec::new();
    for n in 0..8 {
        let state = state.clone();
        at_once.push(tokio::spawn(async move {
            match n % 2 {
                0 => upload_file(&state, vec![b'x'; 12 * 1024 * 1024]).await,
                _ => {
                    let client = Client::new(&state, USER);
                    upload_text(&client, &"y".repeat(6 * 1024 * 1024)).await
                }
            }
        }));
    }
    for upload in at_once {
        let id = upload.await.unwrap();
        assert!(uploads(&state).join(id).exists());
    }
    assert!(used() <= limit, "{} of {limit}", used());
}
