//! What one request may copy and hold. Everything is counted in bytes, so
//! the tests do not depend on how fast the machine is.

use serde_json::{Map, Value, json};

use super::limits::{MAX_ID, MAX_PROPERTIES, Room, copy_at, json_size};
use super::tests::{Client, USER, deliver, send, state};
use super::{CORE, MAX_SIZE_REQUEST, account_id, max_size_upload};

fn size(value: &Value) -> usize {
    value.to_string().len()
}

fn reference(call: &str, name: &str, path: &str) -> Value {
    json!({"resultOf": call, "name": name, "path": path})
}

/// Room enough for `value` in memory, and not a byte more.
fn exactly(value: &Value) -> usize {
    let room = Room::new(usize::MAX);
    assert!(room.take_value(value));
    let mut low = 0;
    let mut high = 1 << 30;
    while low < high {
        let middle = (low + high) / 2;
        match Room::new(middle).take_value(value) {
            true => high = middle,
            false => low = middle + 1,
        }
    }
    low
}

#[test]
fn a_path_copies_what_rfc_8620_says() {
    let value = json!({
        "list": [
            {"id": "a", "ids": ["1", "2"], "deep": [{"x": ["p"]}, {"x": ["q", "r"]}]},
            {"id": "b", "ids": ["3"], "deep": [{"x": []}]},
        ],
        "a/b": {"~": 5},
    });
    for (path, expected) in [
        ("", Some(value.clone())),
        ("/list/0/id", Some(json!("a"))),
        ("/list/*/id", Some(json!(["a", "b"]))),
        ("/list/*/ids", Some(json!(["1", "2", "3"]))),
        ("/list/*/deep/*/x", Some(json!(["p", "q", "r"]))),
        ("/a~1b/~0", Some(json!(5))),
        ("list", None),
        ("/", None),
        ("/list/", None),
        ("/list/2", None),
        ("/list/*/none", None),
        ("/list/0/id/*", None),
        ("/a~1b/*", None),
    ] {
        let room = Room::new(1 << 20);
        assert_eq!(copy_at(&value, path, &room), expected, "{path}");
        assert!(!room.is_full());
    }
    let room = Room::new(1 << 20);
    assert_eq!(copy_at(&value, &"/a".repeat(3000), &room), None);
}

#[test]
fn a_copy_needs_its_room_before_it_is_made() {
    let nested = json!({"list": [
        {"x": [{"y": ["one", "two"]}, {"y": ["three"]}]},
        {"x": [{"y": ["four"]}]},
    ]});
    for path in ["", "/list", "/list/*/x", "/list/*/x/*/y"] {
        let room = Room::new(1 << 20);
        let copy = copy_at(&nested, path, &room).unwrap();
        // It takes at least what the copy is in memory.
        let mut least = exactly(&copy);
        while copy_at(&nested, path, &Room::new(least)).is_none() {
            least += 1;
        }
        assert!(least < 3 * exactly(&copy), "{path}: {least}");
        let room = Room::new(least - 1);
        assert_eq!(copy_at(&nested, path, &room), None);
        assert!(room.is_full(), "{path}");
        // Full is full, for the smallest copy too.
        assert_eq!(copy_at(&json!(1), "", &room), None);
    }
    // Looking through a list costs something when nothing is found.
    let list = json!(vec![json!([]); 1000]);
    let room = Room::new(1000);
    assert_eq!(copy_at(&list, "/*/*", &room), None);
    assert!(room.is_full());
}

/// Each call names the answer before it more than once. The copies end at the
/// limit, and what was answered until then is not much more.
#[tokio::test]
async fn answers_that_grow_from_call_to_call_end_at_the_limit() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let mut calls = vec![json!(["Core/echo", {"a": ["0123456789"]}, "0"])];
    for n in 1..64 {
        let before = reference(&(n - 1).to_string(), "Core/echo", "");
        calls.push(json!(["Core/echo", {"#a": before, "#b": before}, n.to_string()]));
    }
    let responses = client.call(json!(calls)).await;
    assert_eq!(responses.len(), 64);
    let refused = responses.iter().position(|r| r[0] == "error").unwrap();
    assert_eq!(responses[refused][1]["type"], "invalidResultReference");
    assert!((10..30).contains(&refused), "{refused}");
    // The ones after it fail too, as their reference is to an error.
    assert!(responses[refused..].iter().all(|r| r[0] == "error"));
    let total = responses.iter().map(size).sum::<usize>();
    assert!(total < 2 * MAX_SIZE_REQUEST, "{total}");
    // One call with many references to one large answer.
    let text = "x".repeat(1024 * 1024);
    let mut args = Map::new();
    for n in 0..1000 {
        args.insert(format!("#{n}"), reference("0", "Core/echo", "/t"));
    }
    let responses = client
        .call(json!([
            ["Core/echo", {"t": [&text]}, "0"],
            ["Core/echo", args, "1"],
            ["Core/echo", {"#t": reference("0", "Core/echo", "/t/0/0")}, "2"],
            ["Core/echo", {"plain": true}, "3"],
        ]))
        .await;
    assert_eq!(responses[1][1]["type"], "invalidResultReference");
    assert_eq!(responses[2][1]["type"], "invalidResultReference");
    assert_eq!(responses[3][1], json!({"plain": true}));
}

/// What mail apps send to fill a window, with as many emails as a call may
/// have, a dozen times over.
#[tokio::test]
async fn long_chains_of_real_calls_pass() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    for n in 0..20 {
        let message =
            format!("Subject: {n}\r\nMessage-ID: <{n}@example.test>\r\n\r\nText {n}.\r\n");
        deliver(&state, "user", "INBOX", &message);
    }
    let mut calls = Vec::new();
    for n in 0..16 {
        let id = |step: &str| format!("{step}{n}");
        calls.extend([
            json!(["Email/query", {"limit": 1000, "collapseThreads": true}, id("q")]),
            json!(["Email/get", {
                "#ids": reference(&id("q"), "Email/query", "/ids"),
                "properties": ["threadId"],
            }, id("t")]),
            json!(["Thread/get", {
                "#ids": reference(&id("t"), "Email/get", "/list/*/threadId"),
            }, id("m")]),
            json!(["Email/get", {
                "#ids": reference(&id("m"), "Thread/get", "/list/*/emailIds"),
                "properties": ["subject", "from", "preview", "bodyValues", "textBody"],
                "fetchTextBodyValues": true,
            }, id("e")]),
        ]);
    }
    let responses = client.call(json!(calls)).await;
    assert_eq!(responses.len(), 64);
    for response in &responses {
        assert_ne!(response[0], "error", "{response}");
    }
    let last = &responses[63][1]["list"];
    assert_eq!(last.as_array().unwrap().len(), 20);
    assert_eq!(last[0]["bodyValues"].as_object().unwrap().len(), 1);

    // The same with full lists, by the bytes that are counted: 16 chains of
    // three references to a thousand ids each.
    let id = "M0123456789abcdef01234567";
    let threads = json!({"list": vec![json!({"id": id, "emailIds": [id]}); 1000]});
    let room = Room::for_references();
    for _ in 0..16 * 3 {
        let ids = copy_at(&threads, "/list/*/emailIds", &room).unwrap();
        assert_eq!(ids.as_array().unwrap().len(), 1000);
    }
}

#[tokio::test]
async fn an_id_or_property_named_often_is_answered_once() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    deliver(&state, "user", "INBOX", "Subject: once\r\n\r\nText.\r\n");
    let id = client.one("Email/query", json!({})).await["ids"][0].clone();
    let got = client
        .one(
            "Email/get",
            json!({
                "ids": [&id, "none", &id, "none"],
                "properties": vec!["subject"; 1000],
            }),
        )
        .await;
    assert_eq!(got["list"], json!([{"id": &id, "subject": "once"}]));
    assert_eq!(got["notFound"], json!(["none"]));

    let names = |count: usize| {
        (0..count)
            .map(|n| format!("header:X-{n}"))
            .collect::<Vec<_>>()
    };
    for (list, count, fine) in [
        ("properties", MAX_PROPERTIES, true),
        ("properties", MAX_PROPERTIES + 1, false),
        ("bodyProperties", MAX_PROPERTIES + 1, false),
    ] {
        let responses = client
            .call(json!([["Email/get", {"ids": [&id], list: names(count)}, "a"]]))
            .await;
        let refused = responses[0][1]["type"] == "invalidArguments";
        assert_eq!(refused, !fine, "{list} {count}");
    }
}

/// The spelling of a header field does not matter, so one field can be asked
/// for by many names.
#[tokio::test]
async fn an_answer_is_no_larger_than_a_request_may_hold() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let field = "v".repeat(1024 * 1024);
    let message = format!("Subject: large\r\nX-Large: {field}\r\n\r\nText.\r\n");
    deliver(&state, "user", "INBOX", &message);
    let id = client.one("Email/query", json!({})).await["ids"][0].clone();
    let names = |count: u32| {
        (0..count)
            .map(|n| {
                let name = "large"
                    .char_indices()
                    .map(|(at, c)| match n >> at & 1 {
                        1 => c.to_ascii_uppercase(),
                        _ => c,
                    })
                    .collect::<String>();
                // Five letters give 32 spellings, the forms the rest.
                format!(
                    "header:x-{name}{}",
                    ["", ":asRaw", ":all", ":asRaw:all"][n as usize / 32]
                )
            })
            .collect::<Vec<_>>()
    };
    let fits = max_size_upload() * 2 / field.len();
    let get =
        |count: usize| json!(["Email/get", {"ids": [&id], "properties": names(count as u32)}, "a"]);
    let responses = client
        .call(json!([
            get(fits + 1),
            get(fits - 2),
            ["Core/echo", {"t": &field}, "b"],
            ["Core/echo", {"t": &field}, "c"],
            ["Email/get", {"ids": []}, "d"],
        ]))
        .await;
    let kinds = responses
        .iter()
        .map(|response| response[1]["type"].as_str().unwrap_or("fine"))
        .collect::<Vec<_>>();
    // A call that is refused takes no room. The one that fills it is still
    // answered, as it may have changed something.
    let expected = ["requestTooLarge", "fine", "fine", "fine", "requestTooLarge"];
    assert_eq!(kinds, expected);
    let total = responses.iter().map(size).sum::<usize>();
    assert!(total <= max_size_upload() * 2 + field.len());
    // The same for the parts of the body, and for blobs.
    for (method, ids) in [("Email/get", "ids"), ("Email/parse", "blobIds")] {
        let responses = client
            .call(json!([[method, {
                ids: [&id],
                "properties": ["bodyStructure", "textBody", "htmlBody"],
                "bodyProperties": names(fits as u32 / 2),
            }, "a"]]))
            .await;
        assert_eq!(responses[0][1]["type"], "requestTooLarge", "{method}");
    }
}

/// The largest message is still read in one piece.
#[tokio::test]
async fn the_text_of_a_large_message_fits() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let line = format!("{}\r\n", "t".repeat(998));
    let text = line.repeat(max_size_upload() / line.len() - 1);
    deliver(
        &state,
        "user",
        "INBOX",
        &format!("Subject: x\r\n\r\n{text}"),
    );
    let responses = client
        .call(json!([
            ["Email/query", {}, "0"],
            ["Email/get", {
                "#ids": reference("0", "Email/query", "/ids"),
                "fetchTextBodyValues": true,
                "fetchHTMLBodyValues": true,
            }, "1"],
            ["Mailbox/get", {}, "2"],
        ]))
        .await;
    let value = &responses[1][1]["list"][0]["bodyValues"]["1"]["value"];
    assert!(value.as_str().unwrap().len() > text.len() / 1000 * 998);
    assert_eq!(responses[2][0], "Mailbox/get");
}

/// Attachments and texts that are named many times.
#[tokio::test]
async fn a_new_message_is_no_larger_than_the_server_takes() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let drafts = client.mailbox_id(&account_id(USER), "drafts").await;
    let text = "a".repeat(2 * 1024 * 1024);
    let too_many = rmail_common::message_size::max_message_bytes() / text.len() + 1;
    let email = |attachments: Vec<Value>, structure: Value| {
        let mut email = json!({
            "mailboxIds": {&drafts: true},
            "bodyValues": {"t": {"value": &text}},
        });
        match structure {
            Value::Null => email["attachments"] = json!(attachments),
            structure => email["bodyStructure"] = structure,
        }
        email
    };
    let part = json!({"partId": "t", "type": "text/plain"});
    let uploaded = client
        .one(
            "Blob/upload",
            json!({"create": {"b": {"data": [{"data:asText": &text}]}}}),
        )
        .await;
    let blob = json!({"blobId": uploaded["created"]["b"]["id"], "type": "image/png"});
    let texts = json!({"type": "multipart/mixed", "subParts": vec![part; too_many]});
    let made = client
        .one(
            "Email/set",
            json!({"create": {
                "blobs": email(vec![blob.clone(); too_many], Value::Null),
                "texts": email(vec![], texts),
                "fine": email(vec![blob.clone(); 2], Value::Null),
                "none": email(vec![json!({"blobId": "none"})], Value::Null),
            }}),
        )
        .await;
    assert_eq!(made["notCreated"]["blobs"]["type"], "tooLarge");
    assert_eq!(made["notCreated"]["texts"]["type"], "tooLarge");
    assert_eq!(made["notCreated"]["none"]["type"], "invalidProperties");
    assert!(made["created"]["fine"]["id"].is_string(), "{made}");
}

#[tokio::test]
async fn filters_sorts_and_ids_have_a_length() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let anyone = |count: usize| {
        let conditions = (0..count)
            .map(|n| json!({"from": format!("somebody{n}@example.test")}))
            .collect::<Vec<_>>();
        json!({"operator": "OR", "conditions": conditions})
    };
    let sort = |count: usize| json!(vec![json!({"property": "size"}); count]);
    let mailboxes = (0..300)
        .map(|n| format!("F0123456789abcdef{n:08}"))
        .collect::<Vec<_>>();
    for (method, args, error) in [
        ("Email/query", json!({"filter": anyone(300)}), None),
        (
            "Email/query",
            json!({"filter": {"inMailboxOtherThan": mailboxes}}),
            None,
        ),
        (
            "Email/query",
            json!({"filter": anyone(5000)}),
            Some("unsupportedFilter"),
        ),
        (
            "Email/query",
            json!({"filter": {"subject": "s".repeat(100_000)}}),
            Some("unsupportedFilter"),
        ),
        (
            "SearchSnippet/get",
            json!({"emailIds": [], "filter": anyone(5000)}),
            Some("unsupportedFilter"),
        ),
        ("Email/query", json!({"sort": sort(16)}), None),
        (
            "Email/query",
            json!({"sort": sort(17)}),
            Some("unsupportedSort"),
        ),
    ] {
        let responses = client.call(json!([[method, args, "a"]])).await;
        assert_eq!(responses[0][1]["type"].as_str(), error, "{method}");
    }

    for (length, status) in [(MAX_ID, 200), (MAX_ID + 1, 400)] {
        let request = json!({
            "using": [CORE],
            "methodCalls": [],
            "createdIds": {"a": "i".repeat(length)},
        });
        let body = request.to_string().into_bytes();
        let auth = Some(client.auth.as_str());
        let (got, _, _) = send(&state, "POST", "/jmap/api/", auth, body).await;
        assert_eq!(got, status);
    }
}

/// Characters that JSON writes with several bytes count as those.
#[tokio::test]
async fn control_characters_count_as_they_are_written() {
    for text in [
        "plain",
        "\u{1}\u{1f}",
        "\"\\\r\n\t\u{8}\u{c}",
        "\u{7f}\u{fc}\u{20ac}",
    ] {
        assert_eq!(json_size(text) + 2, size(&json!(text)), "{text:?}");
        let value = json!({text: [text]});
        assert!(!Room::new(size(&value) - 1).take_value(&value));
    }

    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let client = Client::new(&state, USER);
    let line = format!("{}\r\n", "\u{1}".repeat(900));
    // One of them written in JSON takes two thirds of the room.
    let text = line.repeat(max_size_upload() * 2 / 9 / line.len());
    for n in 0..2 {
        let message = format!("Subject: {n}\r\n\r\n{text}");
        deliver(&state, "user", "INBOX", &message);
    }
    let ids = client.one("Email/query", json!({})).await["ids"].clone();
    let get = |ids: Value| {
        json!(["Email/get", {
            "ids": ids,
            "properties": ["bodyValues"],
            "fetchTextBodyValues": true,
        }, "a"])
    };
    let responses = client
        .call(json!([get(ids.clone()), get(json!([&ids[0]]))]))
        .await;
    assert_eq!(responses[0][1]["type"], "requestTooLarge");
    assert_eq!(responses[1][0], "Email/get");
    let total = responses.iter().map(size).sum::<usize>();
    assert!(total > max_size_upload(), "{total}");
    assert!(total < max_size_upload() * 2, "{total}");
}
