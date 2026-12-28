//! ActiveSync as a phone uses it, over the router.

use axum::body::Body;
use axum::http::Request;
use base64::Engine;
use rmail_common::http::Peer;
use rmail_common::imap_state;
use serde_json::json;

use super::wbxml::{self, Element};
use crate::api::tests::{route, state};

const DEVICE: &str = "Appl1234567890";

fn request(command: &str, body: Option<&Element>) -> Request<Body> {
    let auth = base64::engine::general_purpose::STANDARD.encode("user@example.test:secret");
    let bytes = body.map(wbxml::encode).unwrap_or_default();
    let mut request = Request::builder()
        .method("POST")
        .uri(format!(
            "{}?Cmd={command}&User=user@example.test&DeviceId={DEVICE}&DeviceType=iPhone",
            super::PATH
        ))
        .header("authorization", format!("Basic {auth}"))
        .header("content-type", "application/vnd.ms-sync.wbxml")
        .header("ms-asprotocolversion", "14.1")
        .body(Body::from(bytes))
        .unwrap();
    request
        .extensions_mut()
        .insert(Peer(Some("192.0.2.9:40000".parse().unwrap())));
    request
}

async fn call(
    state: &std::sync::Arc<crate::api::AppState>,
    command: &str,
    body: Option<&Element>,
) -> Element {
    let response = route(request(command, body), state).await;
    assert_eq!(
        response.status,
        200,
        "{command}: {}",
        String::from_utf8_lossy(&response.body)
    );
    wbxml::decode(&response.body).unwrap_or_else(|e| panic!("{command}: {e}"))
}

fn sync_request(
    collection: &str,
    key: &str,
    commands: Option<Element>,
    window: Option<&str>,
) -> Element {
    let mut c = Element::new("AirSync:Collection")
        .with(Element::text("AirSync:SyncKey", key))
        .with(Element::text("AirSync:CollectionId", collection));
    if key != "0" {
        c.push(Element::new("AirSync:DeletesAsMoves"));
        c.push(Element::new("AirSync:GetChanges"));
        if let Some(window) = window {
            c.push(Element::text("AirSync:WindowSize", window));
        }
        c.push(
            Element::new("AirSync:Options")
                .with(Element::text("AirSync:FilterType", "0"))
                .with(
                    Element::new("AirSyncBase:BodyPreference")
                        .with(Element::text("AirSyncBase:Type", "2"))
                        .with(Element::text("AirSyncBase:TruncationSize", "200000")),
                ),
        );
    }
    if let Some(commands) = commands {
        c.push(commands);
    }
    Element::new("AirSync:Sync").with(Element::new("AirSync:Collections").with(c))
}

fn collection(response: &Element) -> &Element {
    response
        .child("AirSync:Collections")
        .and_then(|c| c.child("AirSync:Collection"))
        .expect("a collection")
}

#[test]
fn query_parameters_plain_and_base64() {
    let plain = super::params("Cmd=Sync&User=a%40b.test&DeviceId=ABC&DeviceType=iPhone").unwrap();
    assert_eq!(
        (
            plain.command.as_str(),
            plain.device.as_str(),
            plain.get("User")
        ),
        ("Sync", "ABC", Some("a@b.test"))
    );
    // Version 141, command 0 (Sync), locale, device id "DEV", no policy key, type "SP".
    let raw = [141u8, 0, 0x09, 0x04, 3, b'D', b'E', b'V', 0, 2, b'S', b'P'];
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    let decoded = super::params(&encoded).unwrap();
    assert_eq!(
        (
            decoded.command.as_str(),
            decoded.device.as_str(),
            decoded.device_type.as_str()
        ),
        ("Sync", "DEV", "SP")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_syncs_reads_moves_and_sends_mail() {
    let td = tempfile::tempdir().unwrap();
    let mail_root = td.path().join("mail");
    std::fs::create_dir_all(&mail_root).unwrap();
    let (submission, mut received) = crate::jmap::tests::fake_submission(mail_root.clone()).await;
    let base = state(&td);
    let state = std::sync::Arc::new(crate::api::AppState {
        mail_root: base.mail_root.clone(),
        db_path: base.db_path.clone(),
        static_dir: base.static_dir.clone(),
        session_secret: base.session_secret.clone(),
        secure_cookies: false,
        throttle: Default::default(),
        revoked: Default::default(),
        submission: Some(submission),
        oauth: None,
        jmap_logins: Default::default(),
        shutdown: None,
        assist_limiter: Default::default(),
    });
    let root = state.mail_root.clone();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    let off = route(
        request(
            "FolderSync",
            Some(
                &Element::new("FolderHierarchy:FolderSync")
                    .with(Element::text("FolderHierarchy:SyncKey", "0")),
            ),
        ),
        &state,
    )
    .await;
    assert_eq!(off.status, 404, "off until the admin turns it on");
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let options = route(
        {
            let mut r = request("", None);
            *r.method_mut() = axum::http::Method::OPTIONS;
            r
        },
        &state,
    )
    .await;
    assert!(
        options
            .headers
            .iter()
            .any(|(k, v)| k == "Ms-Asprotocolversions" && v.contains("14.1")),
        "{:?}",
        options.headers
    );

    for subject in ["First", "Second", "Third"] {
        let message = format!(
            "From: Ann <ann@remote.test>\r\nTo: user@example.test\r\nSubject: {subject}\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>Hello {subject}</p>\r\n--b\r\nContent-Type: text/plain; name=notes.txt\r\nContent-Disposition: attachment; filename=notes.txt\r\n\r\nattached notes\r\n--b--\r\n"
        );
        imap_state::deliver_message(&root, "example.test", "user", message.as_bytes()).unwrap();
    }

    // Provisioning: a policy, then its acknowledgement.
    let ask = Element::new("Provision:Provision").with(Element::new("Provision:Policies").with(
        Element::new("Provision:Policy").with(Element::text(
            "Provision:PolicyType",
            "MS-EAS-Provisioning-WBXML",
        )),
    ));
    let policy = call(&state, "Provision", Some(&ask)).await;
    let policy = policy
        .child("Provision:Policies")
        .and_then(|p| p.child("Provision:Policy"))
        .unwrap();
    assert!(policy.child("Provision:Data").is_some());
    let key = policy.value("Provision:PolicyKey").unwrap();
    let ack = Element::new("Provision:Provision").with(
        Element::new("Provision:Policies").with(
            Element::new("Provision:Policy")
                .with(Element::text(
                    "Provision:PolicyType",
                    "MS-EAS-Provisioning-WBXML",
                ))
                .with(Element::text("Provision:PolicyKey", key))
                .with(Element::text("Provision:Status", "1")),
        ),
    );
    let done = call(&state, "Provision", Some(&ack)).await;
    assert_eq!(done.value("Provision:Status").as_deref(), Some("1"));

    // Folders.
    let folders = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    assert_eq!(
        folders.value("FolderHierarchy:Status").as_deref(),
        Some("1")
    );
    let adds: Vec<&Element> = folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .collect();
    let find = |kind: &str| {
        adds.iter()
            .find(|a| a.value("FolderHierarchy:Type").as_deref() == Some(kind))
            .and_then(|a| a.value("FolderHierarchy:ServerId"))
            .unwrap()
    };
    let (inbox, trash) = (find("2"), find("4"));
    let again = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync").with(Element::text(
                "FolderHierarchy:SyncKey",
                folders.value("FolderHierarchy:SyncKey").unwrap(),
            )),
        ),
    )
    .await;
    assert_eq!(
        again
            .child("FolderHierarchy:Changes")
            .unwrap()
            .value("FolderHierarchy:Count")
            .as_deref(),
        Some("0")
    );

    // Mail: a key, then the messages two at a time.
    let first = call(&state, "Sync", Some(&sync_request(&inbox, "0", None, None))).await;
    assert_eq!(
        collection(&first).value("AirSync:SyncKey").as_deref(),
        Some("1")
    );
    let page = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, "1", None, Some("2"))),
    )
    .await;
    let c = collection(&page);
    assert!(c.child("AirSync:MoreAvailable").is_some());
    let added: Vec<&Element> = c
        .child("AirSync:Commands")
        .unwrap()
        .children_named("AirSync:Add")
        .collect();
    assert_eq!(added.len(), 2);
    let data = added[0].child("AirSync:ApplicationData").unwrap();
    assert_eq!(
        data.value("Email:Subject").as_deref(),
        Some("Third"),
        "newest first"
    );
    let body = data.child("AirSyncBase:Body").unwrap();
    assert_eq!(body.value("AirSyncBase:Type").as_deref(), Some("2"));
    assert!(
        body.value("AirSyncBase:Data")
            .unwrap()
            .contains("Hello Third")
    );
    let reference = data
        .child("AirSyncBase:Attachments")
        .unwrap()
        .child("AirSyncBase:Attachment")
        .unwrap()
        .value("AirSyncBase:FileReference")
        .unwrap();
    let third = added[0].value("AirSync:ServerId").unwrap();
    let key2 = c.value("AirSync:SyncKey").unwrap();
    let rest = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, &key2, None, Some("2"))),
    )
    .await;
    let c = collection(&rest);
    assert_eq!(
        c.child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .count(),
        1
    );
    assert!(c.child("AirSync:MoreAvailable").is_none());
    let key3 = c.value("AirSync:SyncKey").unwrap();

    // The phone reads one; the server flags another; nothing is echoed back.
    let read = Element::new("AirSync:Commands").with(
        Element::new("AirSync:Change")
            .with(Element::text("AirSync:ServerId", third.clone()))
            .with(Element::new("AirSync:ApplicationData").with(Element::text("Email:Read", "1"))),
    );
    let after = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, &key3, Some(read), None)),
    )
    .await;
    let c = collection(&after);
    assert!(
        c.child("AirSync:Commands").is_none(),
        "the phone's own change is not sent back"
    );
    let uid: u64 = third.split(':').nth(1).unwrap().parse().unwrap();
    let flags = imap_state::load_folder(&root, "example.test", "user", "INBOX")
        .unwrap()
        .1
        .into_iter()
        .find(|m| m.uid == uid)
        .unwrap()
        .flags;
    assert!(flags.iter().any(|f| f == "\\Seen"));
    let key4 = c.value("AirSync:SyncKey").unwrap();
    let estimate_request = Element::new("GetItemEstimate:GetItemEstimate").with(
        Element::new("GetItemEstimate:Collections").with(
            Element::new("GetItemEstimate:Collection")
                .with(Element::text("AirSync:SyncKey", key4.clone()))
                .with(Element::text("GetItemEstimate:CollectionId", inbox.clone())),
        ),
    );
    imap_state::set_uid_flags(
        &root,
        "example.test",
        "user",
        "INBOX",
        uid,
        vec!["\\Seen".into(), "\\Flagged".into()],
    )
    .unwrap();
    let estimate = call(&state, "GetItemEstimate", Some(&estimate_request)).await;
    let count = estimate
        .child("GetItemEstimate:Response")
        .unwrap()
        .child("GetItemEstimate:Collection")
        .unwrap()
        .value("GetItemEstimate:Estimate");
    assert_eq!(count.as_deref(), Some("1"));
    // Push: the waiting change is reported at once.
    let ping = Element::new("Ping:Ping")
        .with(Element::text("Ping:HeartbeatInterval", "480"))
        .with(
            Element::new("Ping:Folders").with(
                Element::new("Ping:Folder")
                    .with(Element::text("Ping:Id", inbox.clone()))
                    .with(Element::text("Ping:Class", "Email")),
            ),
        );
    let pinged = call(&state, "Ping", Some(&ping)).await;
    assert_eq!(pinged.value("Ping:Status").as_deref(), Some("2"));
    let flagged = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, &key4, None, None)),
    )
    .await;
    let change = collection(&flagged)
        .child("AirSync:Commands")
        .unwrap()
        .child("AirSync:Change")
        .unwrap();
    assert_eq!(
        change
            .child("AirSync:ApplicationData")
            .unwrap()
            .child("Email:Flag")
            .unwrap()
            .value("Email:FlagStatus")
            .as_deref(),
        Some("2")
    );
    let key5 = collection(&flagged).value("AirSync:SyncKey").unwrap();
    // A repeat of the previous key gets the same answer again.
    let repeat = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, &key4, None, None)),
    )
    .await;
    assert_eq!(
        collection(&repeat).value("AirSync:SyncKey"),
        Some(key5.clone()),
        "the same key again"
    );
    assert!(
        collection(&repeat)
            .child("AirSync:Commands")
            .unwrap()
            .child("AirSync:Change")
            .is_some()
    );

    // The attachment, on request.
    let fetch = Element::new("ItemOperations:ItemOperations").with(
        Element::new("ItemOperations:Fetch")
            .with(Element::text("ItemOperations:Store", "Mailbox"))
            .with(Element::text("AirSyncBase:FileReference", reference)),
    );
    let fetched = call(&state, "ItemOperations", Some(&fetch)).await;
    let data = fetched
        .child("ItemOperations:Response")
        .unwrap()
        .child("ItemOperations:Fetch")
        .unwrap()
        .child("ItemOperations:Properties")
        .unwrap()
        .value("ItemOperations:Data")
        .unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap(),
        b"attached notes"
    );

    // Moved to Trash on the phone; gone from the inbox on the next sync.
    let movement = Element::new("Move:MoveItems").with(
        Element::new("Move:Move")
            .with(Element::text("Move:SrcMsgId", third.clone()))
            .with(Element::text("Move:SrcFldId", inbox.clone()))
            .with(Element::text("Move:DstFldId", trash.clone())),
    );
    let moved = call(&state, "MoveItems", Some(&movement)).await;
    assert_eq!(
        moved
            .child("Move:Response")
            .unwrap()
            .value("Move:Status")
            .as_deref(),
        Some("3")
    );
    let gone = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, &key5, None, None)),
    )
    .await;
    assert_eq!(
        collection(&gone)
            .child("AirSync:Commands")
            .unwrap()
            .child("AirSync:Delete")
            .unwrap()
            .value("AirSync:ServerId")
            .as_deref(),
        Some(third.as_str())
    );

    // Sending, with a copy in Sent.
    let mime = b"From: user@example.test\r\nTo: Bob <bob@remote.test>\r\nBcc: hidden@remote.test\r\nSubject: From my phone\r\n\r\nSent from the phone.\r\n".to_vec();
    let send = Element::new("ComposeMail:SendMail")
        .with(Element::text("ComposeMail:ClientId", "c1"))
        .with(Element::new("ComposeMail:SaveInSentItems"))
        .with(Element {
            opaque: Some(mime),
            ..Element::new("ComposeMail:MIME")
        });
    let response = route(request("SendMail", Some(&send)), &state).await;
    assert_eq!(
        (response.status, response.body.len()),
        (200, 0),
        "success is an empty answer"
    );
    let (envelope, data) = received.recv().await.unwrap();
    assert!(
        envelope.iter().any(|l| l.contains("bob@remote.test"))
            && envelope.iter().any(|l| l.contains("hidden@remote.test"))
    );
    assert!(
        !data.contains("hidden@remote.test"),
        "Bcc stays off the wire"
    );
    let sent = imap_state::list_folders(&root, "example.test", "user")
        .unwrap()
        .into_iter()
        .find(|f| f.special_use.as_deref() == Some("\\Sent"))
        .unwrap();
    assert_eq!(
        imap_state::load_folder(&root, "example.test", "user", &sent.name)
            .unwrap()
            .1
            .len(),
        1
    );

    // Settings: the user's addresses.
    let info = call(
        &state,
        "Settings",
        Some(
            &Element::new("Settings:Settings")
                .with(Element::new("Settings:UserInformation").with(Element::new("Settings:Get"))),
        ),
    )
    .await;
    let get = info
        .child("Settings:UserInformation")
        .unwrap()
        .child("Settings:Get")
        .unwrap();
    assert_eq!(
        get.child("Settings:EmailAddresses")
            .unwrap()
            .value("Settings:SmtpAddress")
            .as_deref(),
        Some("user@example.test")
    );
}

#[test]
fn base64_queries_keep_their_plus_signs() {
    // A device id whose base64 form has a "+" in it.
    let raw = [141u8, 0, 0x09, 0x04, 3, 62, b'E', b'V', 0, 2, b'S', b'P'];
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    assert!(encoded.contains('+'), "{encoded}");
    assert!(super::params(&encoded).is_some());
}

#[tokio::test]
async fn folders_follow_webmails_rules_and_empty_syncs_move_on() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td);
    let root = state.mail_root.clone();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    imap_state::create_folder(&root, "example.test", "user", "Projects").unwrap();
    imap_state::create_folder(&root, "example.test", "user", "Projects/Alpha").unwrap();
    let folders = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    let adds: Vec<&Element> = folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .collect();
    let id = |name: &str| {
        adds.iter()
            .find(|a| a.value("FolderHierarchy:DisplayName").as_deref() == Some(name))
            .and_then(|a| a.value("FolderHierarchy:ServerId"))
            .unwrap()
    };
    let (sent, projects, alpha) = (
        adds.iter()
            .find(|a| a.value("FolderHierarchy:Type").as_deref() == Some("5"))
            .and_then(|a| a.value("FolderHierarchy:ServerId"))
            .unwrap(),
        id("Projects"),
        id("Alpha"),
    );

    let rename = |id: &str, name: &str| {
        Element::new("FolderHierarchy:FolderUpdate")
            .with(Element::text("FolderHierarchy:SyncKey", "1"))
            .with(Element::text("FolderHierarchy:ServerId", id))
            .with(Element::text("FolderHierarchy:ParentId", "0"))
            .with(Element::text("FolderHierarchy:DisplayName", name))
    };
    let refused = call(&state, "FolderUpdate", Some(&rename(&sent, "Outbox2"))).await;
    assert_eq!(
        refused.value("FolderHierarchy:Status").as_deref(),
        Some("3"),
        "special folders stay"
    );
    let create = Element::new("FolderHierarchy:FolderCreate")
        .with(Element::text("FolderHierarchy:SyncKey", "1"))
        .with(Element::text("FolderHierarchy:ParentId", "0"))
        .with(Element::text(
            "FolderHierarchy:DisplayName",
            "Other Users/x",
        ))
        .with(Element::text("FolderHierarchy:Type", "12"));
    assert_eq!(
        call(&state, "FolderCreate", Some(&create))
            .await
            .value("FolderHierarchy:Status")
            .as_deref(),
        Some("10")
    );
    let renamed = call(&state, "FolderUpdate", Some(&rename(&projects, "Work"))).await;
    assert_eq!(
        renamed.value("FolderHierarchy:Status").as_deref(),
        Some("1")
    );
    let db =
        super::state::open(&imap_state::account_maildir(&root, "example.test", "user")).unwrap();
    assert_eq!(
        super::state::folder_name(&db, &alpha).unwrap().as_deref(),
        Some("Work/Alpha"),
        "subfolders keep their ids"
    );

    // An empty Sync repeats the last one at the current key, not the old one.
    let inbox = id("Inbox");
    call(&state, "Sync", Some(&sync_request(&inbox, "0", None, None))).await;
    let first = call(&state, "Sync", Some(&sync_request(&inbox, "1", None, None))).await;
    let key = collection(&first).value("AirSync:SyncKey").unwrap();
    imap_state::deliver_message(
        &root,
        "example.test",
        "user",
        b"From: a@b.test\r\nSubject: New\r\n\r\nhi",
    )
    .unwrap();
    let empty = route(request("Sync", None), &state).await;
    let empty = wbxml::decode(&empty.body).unwrap();
    let c = collection(&empty);
    assert_eq!(
        c.child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .count(),
        1
    );
    assert_eq!(
        c.value("AirSync:SyncKey").unwrap().parse::<i64>().unwrap(),
        key.parse::<i64>().unwrap() + 1,
        "moves on"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn contacts_calendars_and_invitations() {
    use rmail_common::dav::store::{self, Kind};
    let td = tempfile::tempdir().unwrap();
    let state = state(&td);
    let root = state.mail_root.clone();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let conn = rmail_common::jmap::store::open(&root, "example.test", "user").unwrap();
    let book = store::collections(&conn, Kind::AddressBook)
        .unwrap()
        .remove(0);
    store::put(
        &conn,
        &book,
        "c1.vcf",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Ann Smith\r\nN:Smith;Ann;;;\r\nEMAIL:ann@remote.test\r\nEMAIL:a2@remote.test\r\nEMAIL:a3@remote.test\r\nEMAIL:a4@remote.test\r\nTEL;TYPE=CELL:+4512345678\r\nBDAY:--0315\r\nX-KEPT:yes\r\nEND:VCARD\r\n",
        &|_| true,
    )
    .unwrap()
    .unwrap();

    let folders = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    let of_type = |kind: &str| {
        folders
            .child("FolderHierarchy:Changes")
            .unwrap()
            .children_named("FolderHierarchy:Add")
            .find(|a| a.value("FolderHierarchy:Type").as_deref() == Some(kind))
            .and_then(|a| a.value("FolderHierarchy:ServerId"))
            .unwrap_or_else(|| panic!("a folder of type {kind}"))
    };
    let (contacts, calendar, inbox) = (of_type("9"), of_type("8"), of_type("2"));

    // The server's contact goes to the phone.
    call(
        &state,
        "Sync",
        Some(&sync_request(&contacts, "0", None, None)),
    )
    .await;
    let first = call(
        &state,
        "Sync",
        Some(&sync_request(&contacts, "1", None, None)),
    )
    .await;
    let add = collection(&first)
        .child("AirSync:Commands")
        .and_then(|c| c.child("AirSync:Add"))
        .expect("the contact");
    assert_eq!(add.value("AirSync:ServerId").as_deref(), Some("c1.vcf"));
    let data = add.child("AirSync:ApplicationData").unwrap();
    assert_eq!(data.value("Contacts:FirstName").as_deref(), Some("Ann"));
    assert_eq!(
        data.value("Contacts:Email1Address").as_deref(),
        Some("ann@remote.test")
    );
    assert_eq!(
        data.value("Contacts:MobilePhoneNumber").as_deref(),
        Some("+4512345678")
    );

    // The phone adds one and changes the other.
    let commands = Element::new("AirSync:Commands")
        .with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "x1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Contacts:FirstName", "Bob"))
                        .with(Element::text("Contacts:LastName", "Lee"))
                        .with(Element::text(
                            "Contacts:Email1Address",
                            "\"Bob Lee\" <bob@x.test>",
                        )),
                ),
        )
        .with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", "c1.vcf"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Contacts:FirstName", "Ann"))
                        .with(Element::text("Contacts:LastName", "Smith"))
                        .with(Element::text("Contacts:JobTitle", "Engineer"))
                        .with(Element::text("Contacts:Email1Address", "ann@remote.test")),
                ),
        );
    let key = collection(&first).value("AirSync:SyncKey").unwrap();
    call(
        &state,
        "Sync",
        Some(&sync_request(&contacts, &key, Some(commands.clone()), None)),
    )
    .await;
    // The response was lost: the phone sends the same Sync again.
    let second = call(
        &state,
        "Sync",
        Some(&sync_request(&contacts, &key, Some(commands), None)),
    )
    .await;
    let added = collection(&second)
        .child("AirSync:Responses")
        .and_then(|r| r.child("AirSync:Add"))
        .unwrap();
    assert_eq!(added.value("AirSync:Status").as_deref(), Some("1"));
    // Bob is not echoed; Ann comes back merged, with what she was not sent.
    let back = collection(&second)
        .child("AirSync:Commands")
        .expect("Ann's merged card");
    assert!(back.child("AirSync:Add").is_none(), "no echo of the add");
    let merged = back.child("AirSync:Change").unwrap();
    assert_eq!(
        merged
            .child("AirSync:ApplicationData")
            .and_then(|d| d.value("Contacts:Email2Address"))
            .as_deref(),
        Some("a4@remote.test")
    );
    let stored = store::objects(&conn, &book).unwrap();
    assert_eq!(
        stored
            .iter()
            .filter(|o| o.data.contains("bob@x.test"))
            .count(),
        1,
        "a retried Add is not stored twice"
    );
    let ann = stored.iter().find(|o| o.name == "c1.vcf").unwrap();
    assert!(
        ann.data.contains("TITLE:Engineer") && ann.data.contains("X-KEPT:yes"),
        "{}",
        ann.data
    );
    assert!(
        !ann.data.contains("+4512345678") && !ann.data.contains("a2@remote.test"),
        "the phone's version replaces the fields it was sent"
    );
    assert!(
        ann.data.contains("a4@remote.test") && ann.data.contains("--0315"),
        "what it was not sent is kept: {}",
        ann.data
    );

    // A server-side delete reaches the phone.
    store::delete(&conn, &book, "c1.vcf", &|_| true).unwrap();
    let key = collection(&second).value("AirSync:SyncKey").unwrap();
    let third = call(
        &state,
        "Sync",
        Some(&sync_request(&contacts, &key, None, None)),
    )
    .await;
    assert_eq!(
        collection(&third)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Delete"))
            .and_then(|d| d.value("AirSync:ServerId"))
            .as_deref(),
        Some("c1.vcf")
    );

    // An event from the phone lands in the calendar, all-day dates intact.
    call(
        &state,
        "Sync",
        Some(&sync_request(&calendar, "0", None, None)),
    )
    .await;
    let event = Element::new("AirSync:Commands")
        .with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "e1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Calendar:AllDayEvent", "1"))
                        .with(Element::text("Calendar:StartTime", "20261021T220000Z"))
                        .with(Element::text("Calendar:EndTime", "20261022T220000Z"))
                        .with(Element::text("Calendar:Subject", "Holiday")),
                ),
        )
        .with(
            // New Zealand in summer (UTC+13): bias -720, daylight bias -60.
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "e2"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Calendar:TimeZone", {
                            let mut zone = [0u8; 172];
                            zone[..4].copy_from_slice(&(-720i32).to_le_bytes());
                            zone[168..].copy_from_slice(&(-60i32).to_le_bytes());
                            base64::engine::general_purpose::STANDARD.encode(zone)
                        }))
                        .with(Element::text("Calendar:AllDayEvent", "1"))
                        .with(Element::text("Calendar:StartTime", "20261021T110000Z"))
                        .with(Element::text("Calendar:EndTime", "20261022T110000Z"))
                        .with(Element::text("Calendar:Subject", "Kiwi")),
                ),
        );
    let synced = call(
        &state,
        "Sync",
        Some(&sync_request(&calendar, "1", Some(event), None)),
    )
    .await;
    assert_eq!(
        collection(&synced)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .and_then(|a| a.value("AirSync:Status"))
            .as_deref(),
        Some("1")
    );
    let cal = store::collections(&conn, Kind::Calendar)
        .unwrap()
        .into_iter()
        .find(|c| c.name == "default")
        .unwrap();
    let holiday = store::objects(&conn, &cal).unwrap();
    assert!(
        holiday
            .iter()
            .any(|o| o.data.contains("SUMMARY:Kiwi")
                && o.data.contains("DTSTART;VALUE=DATE:20261022")),
        "the date in the phone's zone"
    );
    assert!(
        holiday.iter().any(|o| o.data.contains("SUMMARY:Holiday")
            && o.data.contains("DTSTART;VALUE=DATE:20261022")),
        "{holiday:?}"
    );

    // An invitation shows as a meeting request and is answered from the phone.
    let invite = "From: org@remote.test\r\nTo: user@example.test\r\nSubject: Planning\r\nContent-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:plan-1\r\nDTSTAMP:20261001T000000Z\r\nDTSTART:20261030T100000Z\r\nDTEND:20261030T110000Z\r\nSUMMARY:Planning\r\nORGANIZER:mailto:org@remote.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:user@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    imap_state::deliver_message(&root, "example.test", "user", invite.as_bytes()).unwrap();
    call(&state, "Sync", Some(&sync_request(&inbox, "0", None, None))).await;
    let mail = call(&state, "Sync", Some(&sync_request(&inbox, "1", None, None))).await;
    let message = collection(&mail)
        .child("AirSync:Commands")
        .and_then(|c| c.child("AirSync:Add"))
        .unwrap();
    let data = message.child("AirSync:ApplicationData").unwrap();
    assert_eq!(
        data.value("Email:MessageClass").as_deref(),
        Some("IPM.Schedule.Meeting.Request")
    );
    let request = data.child("Email:MeetingRequest").expect("meeting request");
    assert_eq!(
        request.value("Email:StartTime").as_deref(),
        Some("2026-10-30T10:00:00.000Z")
    );
    let answer = Element::new("MeetingResponse:MeetingResponse").with(
        Element::new("MeetingResponse:Request")
            .with(Element::text("MeetingResponse:UserResponse", "1"))
            .with(Element::text("MeetingResponse:CollectionId", inbox.clone()))
            .with(Element::text(
                "MeetingResponse:RequestId",
                message.value("AirSync:ServerId").unwrap(),
            )),
    );
    let answered = call(&state, "MeetingResponse", Some(&answer)).await;
    let result = answered.child("MeetingResponse:Result").unwrap();
    assert_eq!(result.value("MeetingResponse:Status").as_deref(), Some("1"));
    assert!(result.value("MeetingResponse:CalendarId").is_some());
    let (_, accepted) = store::find_by_uid(&conn, "plan-1")
        .unwrap()
        .expect("in the calendar");
    assert!(
        accepted.data.contains("PARTSTAT=ACCEPTED"),
        "{}",
        accepted.data
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tasks_sync_both_ways() {
    use rmail_common::dav::store::{self, Kind};
    let td = tempfile::tempdir().unwrap();
    let state = state(&td);
    let root = state.mail_root.clone();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let conn = rmail_common::jmap::store::open(&root, "example.test", "user").unwrap();
    let calendar = store::collections(&conn, Kind::Calendar)
        .unwrap()
        .into_iter()
        .find(|c| c.name == "default")
        .unwrap();
    store::put(
        &conn,
        &calendar,
        "t1.ics",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Renew passport\r\nDUE;VALUE=DATE:20261101\r\nPRIORITY:1\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
        &|_| true,
    )
    .unwrap()
    .unwrap();

    let folders = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    let tasks = folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .find(|a| a.value("FolderHierarchy:Type").as_deref() == Some("7"))
        .and_then(|a| a.value("FolderHierarchy:ServerId"))
        .expect("a tasks folder");

    call(&state, "Sync", Some(&sync_request(&tasks, "0", None, None))).await;
    let first = call(&state, "Sync", Some(&sync_request(&tasks, "1", None, None))).await;
    let added: Vec<&Element> = collection(&first)
        .child("AirSync:Commands")
        .unwrap()
        .children_named("AirSync:Add")
        .collect();
    assert_eq!(added.len(), 1, "tasks only, no events");
    let data = added[0].child("AirSync:ApplicationData").unwrap();
    assert_eq!(
        data.value("Tasks:Subject").as_deref(),
        Some("Renew passport")
    );
    assert_eq!(data.value("Tasks:Importance").as_deref(), Some("2"));
    assert_eq!(
        data.value("Tasks:DueDate").as_deref(),
        Some("2026-11-01T00:00:00.000Z")
    );
    assert_eq!(data.value("Tasks:Complete").as_deref(), Some("0"));

    // The phone adds one and completes the other.
    let commands = Element::new("AirSync:Commands")
        .with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "c1"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Tasks:Subject", "Call the bank"))
                        .with(Element::text("Tasks:Importance", "1"))
                        .with(Element::text("Tasks:Complete", "0")),
                ),
        )
        .with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", "t1.ics"))
                .with(
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text("Tasks:Subject", "Renew passport"))
                        .with(Element::text("Tasks:DueDate", "2026-11-01T00:00:00.000Z"))
                        .with(Element::text(
                            "Tasks:UtcDueDate",
                            "2026-10-31T23:00:00.000Z",
                        ))
                        .with(Element::text("Tasks:Complete", "1"))
                        .with(Element::text(
                            "Tasks:DateCompleted",
                            "2026-10-17T10:00:00.000Z",
                        )),
                ),
        );
    let key = collection(&first).value("AirSync:SyncKey").unwrap();
    let second = call(
        &state,
        "Sync",
        Some(&sync_request(&tasks, &key, Some(commands), None)),
    )
    .await;
    assert_eq!(
        collection(&second)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .and_then(|a| a.value("AirSync:Status"))
            .as_deref(),
        Some("1")
    );
    let stored = store::objects(&conn, &calendar).unwrap();
    let passport = stored.iter().find(|o| o.name == "t1.ics").unwrap();
    assert!(
        passport.data.contains("STATUS:COMPLETED")
            && passport.data.contains("DUE;VALUE=DATE:20261101")
            && passport.data.contains("PRIORITY:1"), // left out, so kept
        "{}",
        passport.data
    );
    assert!(
        stored
            .iter()
            .any(|o| o.data.contains("SUMMARY:Call the bank") && o.data.contains("BEGIN:VTODO"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_sync_both_ways_and_keep_their_ids() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td);
    let root = state.mail_root.clone();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let first = crate::notes::create(
        &root,
        "user@example.test",
        "example.test",
        "user",
        None,
        "Packing list\nPassport",
    )
    .unwrap();

    let folders = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    let adds: Vec<&Element> = folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .collect();
    assert!(
        adds.iter()
            .any(|a| a.value("FolderHierarchy:Type").as_deref() == Some("10"))
    );
    assert!(
        !adds.iter().any(
            |a| a.value("FolderHierarchy:DisplayName").as_deref() == Some("Notes")
                && a.value("FolderHierarchy:Type").as_deref() == Some("12")
        ),
        "the IMAP folder is not also a mail folder"
    );

    call(
        &state,
        "Sync",
        Some(&sync_request("notes", "0", None, None)),
    )
    .await;
    let synced = call(
        &state,
        "Sync",
        Some(&sync_request("notes", "1", None, None)),
    )
    .await;
    let add = collection(&synced)
        .child("AirSync:Commands")
        .and_then(|c| c.child("AirSync:Add"))
        .unwrap();
    assert_eq!(add.value("AirSync:ServerId"), Some(first.id.clone()));
    let data = add.child("AirSync:ApplicationData").unwrap();
    assert_eq!(data.value("Notes:Subject").as_deref(), Some("Packing list"));
    assert_eq!(
        data.value("Notes:MessageClass").as_deref(),
        Some("IPM.StickyNote")
    );

    let note = |subject: &str, body: &str| {
        Element::new("AirSync:ApplicationData")
            .with(Element::text("Notes:Subject", subject))
            .with(
                Element::new("AirSyncBase:Body")
                    .with(Element::text("AirSyncBase:Type", "1"))
                    .with(Element::text("AirSyncBase:Data", body)),
            )
    };
    let commands = Element::new("AirSync:Commands")
        .with(
            Element::new("AirSync:Add")
                .with(Element::text("AirSync:ClientId", "n1"))
                .with(note("Ideas", "Ideas\r\nA boat")),
        )
        .with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", first.id.clone()))
                .with(note("Packing list", "Passport\r\nTickets")),
        );
    let key = collection(&synced).value("AirSync:SyncKey").unwrap();
    call(
        &state,
        "Sync",
        Some(&sync_request("notes", &key, Some(commands.clone()), None)),
    )
    .await;
    // The response was lost: the phone sends the same Sync again.
    let second = call(
        &state,
        "Sync",
        Some(&sync_request("notes", &key, Some(commands), None)),
    )
    .await;
    let added = collection(&second)
        .child("AirSync:Responses")
        .and_then(|r| r.child("AirSync:Add"))
        .unwrap();
    assert_eq!(added.value("AirSync:ClientId").as_deref(), Some("n1"));
    assert!(added.value("AirSync:ServerId").is_some());
    assert_eq!(
        collection(&second)
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Add"))
            .and_then(|a| a.value("AirSync:Status"))
            .as_deref(),
        Some("1")
    );
    // The retry's snapshot predates the change, so the stored version of
    // the changed note comes back; the added one is not sent again.
    assert!(
        collection(&second)
            .child("AirSync:Commands")
            .is_none_or(|c| c.child("AirSync:Add").is_none()),
        "no second copy of the added note"
    );
    let stored = crate::notes::list(&root, "example.test", "user").unwrap();
    assert_eq!(stored.len(), 2);
    let packing = stored
        .iter()
        .find(|n| n.id == first.id)
        .expect("same id after the edit");
    assert_eq!(
        packing.text, "Packing list\nPassport\nTickets",
        "the subject leads the text"
    );

    // Deleted on the server: the phone hears of it.
    crate::notes::delete(&root, "example.test", "user", &first.id).unwrap();
    let key = collection(&second).value("AirSync:SyncKey").unwrap();
    let third = call(
        &state,
        "Sync",
        Some(&sync_request("notes", &key, None, None)),
    )
    .await;
    assert_eq!(
        collection(&third)
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Delete"))
            .and_then(|d| d.value("AirSync:ServerId")),
        Some(first.id)
    );
}

/// A waiting Ping compares only the folder's state between polls; it must
/// still see what happens after its first look.
#[tokio::test]
async fn a_waiting_ping_notices_mail_that_arrives_later() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td);
    let root = state.mail_root.clone();
    imap_state::init_account(&root, "example.test", "user").unwrap();
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    let folders = call(
        &state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    let inbox = folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .find(|add| add.value("FolderHierarchy:Type").as_deref() == Some("2"))
        .and_then(|add| add.value("FolderHierarchy:ServerId"))
        .unwrap();
    call(&state, "Sync", Some(&sync_request(&inbox, "0", None, None))).await;
    call(&state, "Sync", Some(&sync_request(&inbox, "1", None, None))).await;
    let ping = Element::new("Ping:Ping")
        .with(Element::text("Ping:HeartbeatInterval", "480"))
        .with(
            Element::new("Ping:Folders").with(
                Element::new("Ping:Folder")
                    .with(Element::text("Ping:Id", inbox))
                    .with(Element::text("Ping:Class", "Email")),
            ),
        );
    let waiting = {
        let state = state.clone();
        tokio::spawn(async move { call(&state, "Ping", Some(&ping)).await })
    };
    // Two polls (5 seconds apart) that find nothing.
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert!(!waiting.is_finished());
    imap_state::deliver_message(&root, "example.test", "user", b"Subject: late\r\n\r\n").unwrap();
    let answer = tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
        .await
        .expect("the ping never noticed")
        .unwrap();
    assert_eq!(answer.value("Ping:Status").as_deref(), Some("2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_request_cannot_ask_for_everything_over_and_over() {
    let td = tempfile::tempdir().unwrap();
    let state = std::sync::Arc::new(state(&td));
    enable(&state);
    let mut request = Element::new("ItemOperations:ItemOperations");
    for _ in 0..600 {
        request.push(
            Element::new("ItemOperations:Fetch")
                .with(Element::text("AirSyncBase:FileReference", "1:1:1")),
        );
    }
    let answer = call(&state, "ItemOperations", Some(&request)).await;
    let statuses: Vec<_> = answer
        .child("ItemOperations:Response")
        .unwrap()
        .children_named("ItemOperations:Fetch")
        .filter_map(|fetch| fetch.value("ItemOperations:Status"))
        .collect();
    assert_eq!(statuses.iter().filter(|status| *status == "6").count(), 512);
    assert_eq!(statuses.iter().filter(|status| *status == "3").count(), 88);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_mail_being_sent_may_be_large() {
    let td = tempfile::tempdir().unwrap();
    let state = std::sync::Arc::new(state(&td));
    enable(&state);
    let large = |command: &str| {
        let mut request = request(command, None);
        *request.body_mut() = Body::from(vec![0u8; super::MAX_REQUEST_BYTES + 1]);
        request
    };
    assert_eq!(route(large("Sync"), &state).await.status, 413);
    // Not a message, but read in full to find that out.
    assert_ne!(route(large("SendMail"), &state).await.status, 413);
}

fn enable(state: &crate::api::AppState) {
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
    imap_state::init_account(&state.mail_root, "example.test", "user").unwrap();
}

/// The id of the first folder of a kind (2 is the inbox).
async fn folder(state: &std::sync::Arc<crate::api::AppState>, kind: &str) -> String {
    let request = Element::new("FolderHierarchy:FolderSync")
        .with(Element::text("FolderHierarchy:SyncKey", "0"));
    let folders = call(state, "FolderSync", Some(&request)).await;
    folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .find(|add| add.value("FolderHierarchy:Type").as_deref() == Some(kind))
        .and_then(|add| add.value("FolderHierarchy:ServerId"))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn inline_images_are_fetched_apart_from_the_text() {
    let td = tempfile::tempdir().unwrap();
    let state = std::sync::Arc::new(state(&td));
    enable(&state);
    let message = "From: ann@remote.test\r\nTo: user@example.test\r\nSubject: Logo\r\nContent-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>Look <img src=\"cid:logo@x\"></p>\r\n--b\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--b--\r\n";
    imap_state::deliver_message(&state.mail_root, "example.test", "user", message.as_bytes())
        .unwrap();
    let inbox = folder(&state, "2").await;
    call(&state, "Sync", Some(&sync_request(&inbox, "0", None, None))).await;
    let synced = call(&state, "Sync", Some(&sync_request(&inbox, "1", None, None))).await;
    let data = collection(&synced)
        .child("AirSync:Commands")
        .and_then(|commands| commands.child("AirSync:Add"))
        .and_then(|add| add.child("AirSync:ApplicationData"))
        .unwrap();
    let body = data
        .child("AirSyncBase:Body")
        .and_then(|body| body.value("AirSyncBase:Data"))
        .unwrap();
    assert!(body.contains("cid:logo@x"), "{body}");
    assert!(!body.contains("data:"), "{body}");
    let image = data
        .child("AirSyncBase:Attachments")
        .and_then(|list| list.child("AirSyncBase:Attachment"))
        .unwrap();
    assert_eq!(
        image.value("AirSyncBase:ContentId").as_deref(),
        Some("logo@x")
    );
    assert_eq!(image.value("AirSyncBase:IsInline").as_deref(), Some("1"));
    let fetch = Element::new("ItemOperations:ItemOperations").with(
        Element::new("ItemOperations:Fetch").with(Element::text(
            "AirSyncBase:FileReference",
            image.value("AirSyncBase:FileReference").unwrap(),
        )),
    );
    let fetched = call(&state, "ItemOperations", Some(&fetch)).await;
    let status = fetched
        .child("ItemOperations:Response")
        .and_then(|response| response.child("ItemOperations:Fetch"))
        .and_then(|fetch| fetch.value("ItemOperations:Status"));
    assert_eq!(status.as_deref(), Some("1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_ping_ends_when_the_sign_in_changes() {
    let td = tempfile::tempdir().unwrap();
    let state = std::sync::Arc::new(state(&td));
    enable(&state);
    let inbox = folder(&state, "2").await;
    call(&state, "Sync", Some(&sync_request(&inbox, "0", None, None))).await;
    let ping = Element::new("Ping:Ping")
        .with(Element::text("Ping:HeartbeatInterval", "480"))
        .with(
            Element::new("Ping:Folders").with(
                Element::new("Ping:Folder")
                    .with(Element::text("Ping:Id", inbox))
                    .with(Element::text("Ping:Class", "Email")),
            ),
        );
    let waiting = route(request("Ping", Some(&ping)), &state);
    let ended = crate::api::tests::while_sign_in_changes(&state, waiting).await;
    assert_eq!(ended.status, 401);
}

/// An account whose administrator has turned ActiveSync on.
fn phone(td: &tempfile::TempDir) -> std::sync::Arc<crate::api::AppState> {
    let state = state(td);
    imap_state::init_account(&state.mail_root, "example.test", "user").unwrap();
    turn_on(&state);
    state
}

fn turn_on(state: &crate::api::AppState) {
    let mut settings = rmail_common::settings::open(&state.db_path).unwrap();
    rmail_common::settings::write_raw(
        &mut settings,
        &[("activesync.enabled".to_string(), Some(json!(true)))]
            .into_iter()
            .collect(),
    )
    .unwrap();
}

/// The ids of the device's folders by type.
async fn folder_ids(
    state: &std::sync::Arc<crate::api::AppState>,
) -> std::collections::HashMap<String, String> {
    let folders = call(
        state,
        "FolderSync",
        Some(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:SyncKey", "0")),
        ),
    )
    .await;
    folders
        .child("FolderHierarchy:Changes")
        .unwrap()
        .children_named("FolderHierarchy:Add")
        .map(|add| {
            (
                add.value("FolderHierarchy:Type").unwrap(),
                add.value("FolderHierarchy:ServerId").unwrap(),
            )
        })
        .collect()
}

/// Sync a folder with some commands; returns the answer and the next key.
async fn exchange(
    state: &std::sync::Arc<crate::api::AppState>,
    folder: &str,
    key: &str,
    commands: Vec<Element>,
) -> (Element, String) {
    let commands = (!commands.is_empty()).then(|| {
        let mut all = Element::new("AirSync:Commands");
        all.children = commands;
        all
    });
    let answer = call(
        state,
        "Sync",
        Some(&sync_request(folder, key, commands, None)),
    )
    .await;
    let answer = collection(&answer).clone();
    assert_eq!(answer.value("AirSync:Status").as_deref(), Some("1"));
    let key = answer.value("AirSync:SyncKey").unwrap();
    (answer, key)
}

fn item(command: &str, id: (&str, &str), data: Element) -> Element {
    Element::new(command)
        .with(Element::text(id.0, id.1))
        .with(data)
}

#[tokio::test(flavor = "multi_thread")]
async fn recurring_events_sync_both_ways() {
    use rmail_common::dav::store::{self, Kind};
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let conn = rmail_common::jmap::store::open(&state.mail_root, "example.test", "user").unwrap();
    let default = store::collections(&conn, Kind::Calendar)
        .unwrap()
        .into_iter()
        .find(|c| c.name == "default")
        .unwrap();
    let put = |name: &str, lines: &str| {
        store::put(
            &conn,
            &default,
            name,
            &format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n{lines}END:VEVENT\r\nEND:VCALENDAR\r\n"),
            &|_| true,
        )
        .unwrap()
        .unwrap();
    };
    let get = |name: &str| store::object(&conn, &default, name).unwrap().unwrap();
    put(
        "team.ics",
        "UID:team\r\nDTSTART;TZID=Europe/Copenhagen:20260113T090000\r\nDTEND;TZID=Europe/Copenhagen:20260113T100000\r\nSUMMARY:Team\r\n\
         RRULE:FREQ=MONTHLY;BYDAY=2TU\r\nEXDATE;TZID=Europe/Copenhagen:20260714T090000\r\n\
         BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
    );
    put(
        "theirs.ics",
        "UID:theirs\r\nDTSTART:20260113T090000Z\r\nDTEND:20260113T100000Z\r\nSUMMARY:Theirs\r\n\
         ORGANIZER:mailto:boss@remote.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:user@example.test\r\n",
    );
    let calendar = folder_ids(&state).await["8"].clone();
    let (_, key) = exchange(&state, &calendar, "0", Vec::new()).await;
    let (first, key) = exchange(&state, &calendar, &key, Vec::new()).await;
    let sent = |id: &str| {
        first
            .child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .find(|add| add.value("AirSync:ServerId").as_deref() == Some(id))
            .and_then(|add| add.child("AirSync:ApplicationData"))
            .unwrap()
            .clone()
    };
    let team = sent("team.ics");
    assert_eq!(team.value("Calendar:Reminder").as_deref(), Some("15"));
    let rule = team.child("Calendar:Recurrence").unwrap();
    assert_eq!(
        ["Type", "WeekOfMonth", "DayOfWeek"]
            .map(|tag| rule.value(&format!("Calendar:{tag}")).unwrap()),
        ["3", "2", "4"],
        "the second Tuesday, not the 13th"
    );
    assert!(
        super::zone::offsets(&team.value("Calendar:TimeZone").unwrap()) == [3600, 7200],
        "the zone's rules, not zeros"
    );
    let deleted = &team.child("Calendar:Exceptions").unwrap().children[0];
    assert_eq!(
        deleted.value("Calendar:ExceptionStartTime").as_deref(),
        Some("20260714T070000Z")
    );

    // The phone renames the series, sets an alarm on the invitation (and
    // tries to rename that too), and makes a repeat of its own.
    let set = |data: &Element, tag: &str, value: &str| {
        let mut data = data.clone();
        data.children.retain(|c| !c.is(tag));
        data.push(Element::text(tag, value));
        data
    };
    let renamed = set(&team, "Calendar:Subject", "Whole team");
    let theirs = set(
        &set(&sent("theirs.ics"), "Calendar:Subject", "Mine"),
        "Calendar:Reminder",
        "30",
    );
    let fortnightly = Element::new("AirSync:ApplicationData")
        .with(Element::text(
            "Calendar:TimeZone",
            team.value("Calendar:TimeZone").unwrap(),
        ))
        .with(Element::text("Calendar:StartTime", "20260302T070000Z"))
        .with(Element::text("Calendar:EndTime", "20260302T080000Z"))
        .with(Element::text("Calendar:Subject", "Gym"))
        .with(
            Element::new("Calendar:Recurrence")
                .with(Element::text("Calendar:Type", "1"))
                .with(Element::text("Calendar:Interval", "2"))
                .with(Element::text("Calendar:DayOfWeek", "10"))
                .with(Element::text("Calendar:Occurrences", "6")),
        )
        .with(
            Element::new("Calendar:Exceptions").with(
                Element::new("Calendar:Exception")
                    .with(Element::text("Calendar:Deleted", "1"))
                    .with(Element::text(
                        "Calendar:ExceptionStartTime",
                        "20260330T060000Z",
                    )),
            ),
        );
    let lunar = Element::new("AirSync:ApplicationData")
        .with(Element::text("Calendar:StartTime", "20260302T070000Z"))
        .with(Element::text("Calendar:EndTime", "20260302T080000Z"))
        .with(
            Element::new("Calendar:Recurrence")
                .with(Element::text("Calendar:Type", "2"))
                .with(Element::text("Calendar:CalendarType", "15")),
        );
    let (answer, key) = exchange(
        &state,
        &calendar,
        &key,
        vec![
            item("AirSync:Change", ("AirSync:ServerId", "team.ics"), renamed),
            item("AirSync:Change", ("AirSync:ServerId", "theirs.ics"), theirs),
            item("AirSync:Add", ("AirSync:ClientId", "gym"), fortnightly),
            item("AirSync:Add", ("AirSync:ClientId", "lunar"), lunar),
        ],
    )
    .await;
    let team = get("team.ics").data;
    assert!(
        team.contains("SUMMARY:Whole team")
            && team.contains("RRULE:FREQ=MONTHLY;BYDAY=2TU\r\n")
            && team.contains("EXDATE;TZID=Europe/Copenhagen:20260714T090000")
            && team.contains("TRIGGER:-PT15M"),
        "{team}"
    );
    let theirs = get("theirs.ics").data;
    assert!(
        theirs.contains("SUMMARY:Theirs") && theirs.contains("TRIGGER:-PT30M"),
        "{theirs}"
    );
    // The meeting goes back as it is; the others are as the phone has them.
    let back: Vec<_> = answer
        .child("AirSync:Commands")
        .map(|commands| commands.children.clone())
        .unwrap_or_default();
    assert_eq!(back.len(), 1, "{back:?}");
    assert_eq!(
        back[0].value("AirSync:ServerId").as_deref(),
        Some("theirs.ics")
    );
    assert_eq!(
        back[0]
            .child("AirSync:ApplicationData")
            .and_then(|data| data.value("Calendar:Subject"))
            .as_deref(),
        Some("Theirs")
    );
    let statuses: Vec<_> = answer
        .child("AirSync:Responses")
        .unwrap()
        .children_named("AirSync:Add")
        .map(|add| {
            (
                add.value("AirSync:Status").unwrap(),
                add.value("AirSync:ServerId"),
            )
        })
        .collect();
    assert_eq!(statuses[0].0, "1");
    assert_eq!(statuses[1], ("6".to_string(), None), "refused by itself");
    let gym = get(statuses[0].1.as_deref().unwrap()).data;
    assert!(
        gym.contains("DTSTART;TZID=Europe/Berlin:20260302T080000")
            && gym.contains("RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=6")
            && gym.contains("EXDATE;TZID=Europe/Berlin:20260330T080000"),
        "{gym}"
    );
    let (quiet, _) = exchange(&state, &calendar, &key, Vec::new()).await;
    assert!(quiet.child("AirSync:Commands").is_none(), "{quiet:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn out_of_office_is_the_vacation_response() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let oof = |inner: Element| {
        Element::new("Settings:Settings").with(Element::new("Settings:Oof").with(inner))
    };
    let mut set = Element::new("Settings:Set")
        .with(Element::text("Settings:OofState", "2"))
        .with(Element::text(
            "Settings:StartTime",
            "2026-12-24T08:00:00.000Z",
        ))
        .with(Element::text(
            "Settings:EndTime",
            "2027-01-04T08:00:00.000Z",
        ));
    for (audience, enabled) in [
        ("Settings:AppliesToInternal", "1"),
        ("Settings:AppliesToExternalKnown", "1"),
        ("Settings:AppliesToExternalUnknown", "0"),
    ] {
        set.push(
            Element::new("Settings:OofMessage")
                .with(Element::new(audience))
                .with(Element::text("Settings:Enabled", enabled))
                .with(Element::text("Settings:ReplyMessage", "Back in January."))
                .with(Element::text("Settings:BodyType", "Text")),
        );
    }
    let answer = call(&state, "Settings", Some(&oof(set.clone()))).await;
    let status = |answer: &Element| {
        answer
            .child("Settings:Oof")
            .and_then(|oof| oof.value("Settings:Status"))
            .unwrap()
    };
    assert_eq!(status(&answer), "1");
    let stored =
        rmail_common::db::get_vacation_response(&state.db_path, "user@example.test").unwrap();
    assert!(stored.enabled && stored.contacts_only);
    assert_eq!(stored.text_body.as_deref(), Some("Back in January."));
    assert_eq!(
        (stored.from_date, stored.to_date),
        (Some(1_798_099_200), Some(1_799_049_600))
    );

    let get = Element::new("Settings:Get").with(Element::text("Settings:BodyType", "HTML"));
    let answer = call(&state, "Settings", Some(&oof(get))).await;
    let shown = answer
        .child("Settings:Oof")
        .and_then(|oof| oof.child("Settings:Get"))
        .unwrap();
    assert_eq!(shown.value("Settings:OofState").as_deref(), Some("2"));
    let messages: Vec<_> = shown.children_named("Settings:OofMessage").collect();
    assert_eq!(messages.len(), 3);
    assert_eq!(
        messages[0].value("Settings:ReplyMessage").as_deref(),
        Some("Back in January.")
    );

    // Refused as a whole: no end.
    set.children.retain(|c| !c.is("Settings:EndTime"));
    let answer = call(&state, "Settings", Some(&oof(set))).await;
    assert_eq!(status(&answer), "2");
    assert_eq!(
        rmail_common::db::get_vacation_response(&state.db_path, "user@example.test").unwrap(),
        stored
    );
}

/// A phone whose mail goes to a submission service, with `meanwhile` run
/// for each message between its being read and its being accepted.
async fn sending_phone(
    td: &tempfile::TempDir,
    meanwhile: impl Fn(&std::path::Path) + Send + 'static,
) -> (
    std::sync::Arc<crate::api::AppState>,
    tokio::sync::mpsc::UnboundedReceiver<(Vec<String>, String)>,
) {
    let mail_root = td.path().join("mail");
    std::fs::create_dir_all(&mail_root).unwrap();
    let (service, received) = crate::jmap::tests::fake_submission(mail_root.clone()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = submitting_to(&phone(td), address);
    tokio::spawn(async move {
        while let Ok((mut device, _)) = listener.accept().await {
            meanwhile(&mail_root);
            let mut service = tokio::net::TcpStream::connect(service).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut device, &mut service).await;
        }
    });
    (state, received)
}

/// The same server with its submission service at `address`.
fn submitting_to(
    base: &crate::api::AppState,
    address: std::net::SocketAddr,
) -> std::sync::Arc<crate::api::AppState> {
    std::sync::Arc::new(crate::api::AppState {
        mail_root: base.mail_root.clone(),
        db_path: base.db_path.clone(),
        static_dir: base.static_dir.clone(),
        session_secret: base.session_secret.clone(),
        secure_cookies: false,
        throttle: Default::default(),
        revoked: Default::default(),
        submission: Some(address),
        oauth: None,
        jmap_logins: Default::default(),
        shutdown: None,
        assist_limiter: Default::default(),
    })
}

/// A message of the device's, under a ClientId of its own.
fn compose(command: &str, message: &[u8], source: Option<(&str, &str)>) -> Element {
    let id = format!("{:032x}", rand::random::<u128>());
    let mut request = Element::new(command).with(Element::text("ComposeMail:ClientId", id));
    if let Some((folder, item)) = source {
        request.push(
            Element::new("ComposeMail:Source")
                .with(Element::text("ComposeMail:FolderId", folder))
                .with(Element::text("ComposeMail:ItemId", item)),
        );
    }
    request
        .with(Element::new("ComposeMail:SaveInSentItems"))
        .with(Element {
            opaque: Some(message.to_vec()),
            ..Element::new("ComposeMail:MIME")
        })
}

fn stored(state: &crate::api::AppState, folder: &str) -> Vec<imap_state::Message> {
    imap_state::load_folder(&state.mail_root, "example.test", "user", folder)
        .unwrap()
        .1
}

#[tokio::test(flavor = "multi_thread")]
async fn replies_and_forwards_carry_the_original_unharmed() {
    const ORIGINAL: &[u8] = b"From: Ann <ann@remote.test>\r\nTo: user@example.test\r\nSubject: Lunch\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\nR\xF8dgr\xF8d?\r\n";
    let td = tempfile::tempdir().unwrap();
    // Another client flags the original while the message is being sent.
    let (state, mut received) = sending_phone(&td, |root| {
        let messages = imap_state::load_folder(root, "example.test", "user", "INBOX")
            .unwrap()
            .1;
        for message in messages {
            let mut flags = message.flags.clone();
            flags.push("\\Flagged".into());
            imap_state::set_uid_flags(root, "example.test", "user", "INBOX", message.uid, flags)
                .unwrap();
        }
    })
    .await;
    imap_state::deliver_message(&state.mail_root, "example.test", "user", ORIGINAL).unwrap();
    let inbox = folder_ids(&state).await["2"].clone();
    let uid = stored(&state, "INBOX")[0].uid;
    let item = format!("{inbox}:{uid}");
    let send = async |command: &str, message: &Element| {
        let response = route(request(command, Some(message)), &state).await;
        (response.status, response.body)
    };

    // The reply, in Latin-1 with a hidden recipient.
    let reply = b"To: ann@remote.test\r\nBcc: hidden@remote.test\r\nSubject: Re: Lunch\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\nJa, bl\xE5b\xE6r\r\n";
    let message = compose("ComposeMail:SmartReply", reply, Some((&inbox, &item)));
    assert_eq!(send("SmartReply", &message).await, (200, Vec::new()));
    let (envelope, wire) = received.recv().await.unwrap();
    assert_eq!(envelope.len(), 3, "{envelope:?}");
    assert!(!wire.contains("hidden@"));
    let text = rmail_common::mime::parse_message(wire.as_bytes()).text_body;
    assert!(
        text.starts_with("Ja, bl\u{e5}b\u{e6}r")
            && text.contains("Ann <ann@remote.test> wrote:")
            && text.contains("> R\u{f8}dgr\u{f8}d?"),
        "{text}"
    );
    let flags = stored(&state, "INBOX")[0].flags.clone();
    for flag in ["\\Flagged", "\\Answered"] {
        assert!(flags.iter().any(|f| f == flag), "{flag} in {flags:?}");
    }

    // The same with the original already in it goes out as it is.
    let mut whole = compose("ComposeMail:SmartReply", reply, Some((&inbox, &item)));
    whole.push(Element::new("ComposeMail:ReplaceMime"));
    assert_eq!(send("SmartReply", &whole).await, (200, Vec::new()));
    let (_, wire) = received.recv().await.unwrap();
    assert!(
        wire.contains("Ja, bl\u{e5}b\u{e6}r") && !wire.contains("wrote:"),
        "Latin-1 as sent: {wire}"
    );
    let copies = stored(&state, "Sent");
    let copy = std::fs::read(&copies.iter().max_by_key(|m| m.uid).unwrap().path).unwrap();
    assert!(copy.ends_with(reply), "the copy keeps its bytes and Bcc");

    let message = compose(
        "ComposeMail:SmartForward",
        b"To: bob@remote.test\r\nSubject: Fwd: Lunch\r\n\r\nSee below\r\n",
        Some((&inbox, &item)),
    );
    assert_eq!(send("SmartForward", &message).await, (200, Vec::new()));
    let (envelope, wire) = received.recv().await.unwrap();
    assert_eq!(envelope.len(), 2, "not the original's recipients");
    assert!(wire.contains("message/rfc822") && wire.contains("\nR\u{f8}dgr\u{f8}d?\n"));
    assert!(
        stored(&state, "INBOX")[0]
            .flags
            .iter()
            .any(|f| f == "$Forwarded")
    );

    // Without its original a reply is not what the user saw.
    let gone = compose(
        "ComposeMail:SmartReply",
        reply,
        Some((&inbox, &format!("{inbox}:9999"))),
    );
    let (status, body) = send("SmartReply", &gone).await;
    assert_eq!(status, 200);
    assert_eq!(
        wbxml::decode(&body)
            .unwrap()
            .value("ComposeMail:Status")
            .as_deref(),
        Some("150")
    );
    assert!(received.try_recv().is_err());

    // The device that asks for the message itself gets it all.
    let fetch = Element::new("ItemOperations:ItemOperations").with(
        Element::new("ItemOperations:Fetch")
            .with(Element::text("ItemOperations:Store", "Mailbox"))
            .with(Element::text("AirSync:CollectionId", inbox.clone()))
            .with(Element::text("AirSync:ServerId", item.clone()))
            .with(
                Element::new("ItemOperations:Options")
                    .with(Element::text("AirSync:MIMESupport", "2"))
                    .with(
                        Element::new("AirSyncBase:BodyPreference")
                            .with(Element::text("AirSyncBase:Type", "4")),
                    ),
            ),
    );
    let fetched = call(&state, "ItemOperations", Some(&fetch)).await;
    let mime = fetched
        .child("ItemOperations:Response")
        .and_then(|r| r.child("ItemOperations:Fetch"))
        .and_then(|f| f.child("ItemOperations:Properties"))
        .and_then(|p| p.child("AirSyncBase:Body"))
        .and_then(|b| b.value("AirSyncBase:Data"))
        .unwrap();
    assert_eq!(
        rmail_common::mime::parse_message(mime.as_bytes())
            .text_body
            .trim_end(),
        "R\u{f8}dgr\u{f8}d?"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_sent_again_goes_out_once() {
    let td = tempfile::tempdir().unwrap();
    let (state, mut received) = sending_phone(&td, |_| {
        std::thread::sleep(std::time::Duration::from_millis(300));
    })
    .await;
    imap_state::deliver_message(
        &state.mail_root,
        "example.test",
        "user",
        b"From: ann@remote.test\r\nSubject: Lunch\r\n\r\nSoup?\r\n",
    )
    .unwrap();
    let inbox = folder_ids(&state).await["2"].clone();
    let original = format!("{inbox}:{}", stored(&state, "INBOX")[0].uid);
    let send = async |state: &std::sync::Arc<crate::api::AppState>, message: &Element| {
        let response = route(request(message.name, Some(message)), state).await;
        assert_eq!(response.status, 200);
        (!response.body.is_empty()).then(|| {
            wbxml::decode(&response.body)
                .unwrap()
                .value("ComposeMail:Status")
                .unwrap()
        })
    };
    // Nothing answers there: the message did not go out.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nowhere = submitting_to(&state, gone.local_addr().unwrap());
    drop(gone);
    for command in ["SendMail", "SmartReply", "SmartForward"] {
        let message = compose(
            &format!("ComposeMail:{command}"),
            b"To: bob@remote.test\r\nSubject: Hi\r\n\r\nHi\r\n",
            (command != "SendMail").then_some((inbox.as_str(), original.as_str())),
        );
        assert_eq!(send(&nowhere, &message).await.as_deref(), Some("120"));
        // Two at once: one of them is sent, the other told to ask again.
        let (one, two) = tokio::join!(send(&state, &message), send(&state, &message));
        let answers = [&one, &two];
        assert_eq!(
            answers.iter().filter(|answer| answer.is_none()).count(),
            1,
            "{answers:?}"
        );
        assert!(
            answers
                .iter()
                .all(|answer| matches!(answer.as_deref(), None | Some("111" | "118"))),
            "{answers:?}"
        );
        assert_eq!(send(&state, &message).await.as_deref(), Some("118"));
        received.recv().await.unwrap();
        assert!(received.try_recv().is_err());
    }
    assert_eq!(stored(&state, "Sent").len(), 3);
    // Another message under an id that was used is not lost.
    let first = compose(
        "ComposeMail:SendMail",
        b"To: bob@remote.test\r\nSubject: One\r\n\r\nHi\r\n",
        None,
    );
    let mut second = compose(
        "ComposeMail:SendMail",
        b"To: bob@remote.test\r\nSubject: Two\r\n\r\nHi\r\n",
        None,
    );
    second.children[0] = first.children[0].clone();
    for (message, subject) in [(&first, "Subject: One"), (&second, "Subject: Two")] {
        assert_eq!(send(&state, message).await, None);
        assert!(received.recv().await.unwrap().1.contains(subject));
    }
    for message in [&first, &second] {
        assert_eq!(send(&state, message).await.as_deref(), Some("118"));
    }
    // An id no device makes up, and messages without one.
    let mut message = compose(
        "ComposeMail:SendMail",
        b"To: bob@remote.test\r\n\r\nHi\r\n",
        None,
    );
    message.children[0] = Element::text("ComposeMail:ClientId", "x".repeat(10_000));
    assert_eq!(send(&state, &message).await.as_deref(), Some("103"));
    message.children.remove(0);
    for _ in 0..2 {
        assert_eq!(send(&state, &message).await, None);
        received.recv().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn guests_hear_only_of_changes_that_concern_them() {
    use rmail_common::dav::store;
    let td = tempfile::tempdir().unwrap();
    let (state, mut received) = sending_phone(&td, |_| ()).await;
    let conn = rmail_common::jmap::store::open(&state.mail_root, "example.test", "user").unwrap();
    let default = store::default_calendar(&conn).unwrap();
    let people = "ORGANIZER:mailto:user@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:user@example.test\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@remote.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:eve@remote.test\r\n";
    store::put(
        &conn,
        &default,
        "team.ics",
        &format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:team\r\nSEQUENCE:4\r\nDTSTART:20260113T090000Z\r\n\
             DTEND:20260113T100000Z\r\nSUMMARY;LANGUAGE=en:Team\r\nRRULE:FREQ=WEEKLY\r\n{people}END:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:team\r\nSEQUENCE:4\r\nRECURRENCE-ID:20260120T090000Z\r\nDTSTART:20260120T130000Z\r\n\
             DTEND:20260120T140000Z\r\nSUMMARY:Team\r\n{people}END:VEVENT\r\nEND:VCALENDAR\r\n"
        ),
        &|_| true,
    )
    .unwrap()
    .unwrap();
    let get = || {
        store::object(&conn, &default, "team.ics")
            .unwrap()
            .unwrap()
            .data
    };
    let calendar = folder_ids(&state).await["8"].clone();
    let (_, key) = exchange(&state, &calendar, "0", Vec::new()).await;
    let (first, mut key) = exchange(&state, &calendar, &key, Vec::new()).await;
    let mut data = first
        .child("AirSync:Commands")
        .and_then(|commands| commands.child("AirSync:Add"))
        .and_then(|add| add.child("AirSync:ApplicationData"))
        .unwrap()
        .clone();
    let mut save = async |data: &Element| {
        let change = item(
            "AirSync:Change",
            ("AirSync:ServerId", "team.ics"),
            data.clone(),
        );
        key = exchange(&state, &calendar, &key, vec![change]).await.1;
        get()
    };
    // A reminder, twice: for the user alone.
    data.push(Element::text("Calendar:Reminder", "30"));
    for _ in 0..2 {
        let now = save(&data).await;
        assert!(
            now.contains("TRIGGER:-PT30M") && now.matches("SEQUENCE:4\r\n").count() == 2,
            "{now}"
        );
    }
    // Another title: news for both, once.
    data.children.retain(|c| !c.is("Calendar:Subject"));
    data.push(Element::text("Calendar:Subject", "Whole team"));
    let now = save(&data).await;
    assert_eq!(now.matches("SEQUENCE:5\r\n").count(), 2, "{now}");
    let mut told = Vec::new();
    while told.len() < 2 {
        let (envelope, message) = received.recv().await.unwrap();
        assert!(
            message.contains("Subject: Invitation: Whole team"),
            "{message}"
        );
        told.extend(envelope.into_iter().skip(1));
    }
    told.sort();
    assert_eq!(
        told,
        ["RCPT TO:<bob@remote.test>", "RCPT TO:<eve@remote.test>"]
    );
    // Bob is taken off the series: he hears that, and nobody anything else.
    let guests = data
        .children
        .iter_mut()
        .find(|c| c.is("Calendar:Attendees"))
        .unwrap();
    guests
        .children
        .retain(|guest| guest.value("Calendar:Email").as_deref() != Some("bob@remote.test"));
    let now = save(&data).await;
    assert!(!now.contains("bob@") && now.contains("eve@"), "{now}");
    let (envelope, message) = received.recv().await.unwrap();
    assert!(
        message.contains("Subject: Cancelled: Whole team"),
        "{message}"
    );
    assert_eq!(envelope[1..], ["RCPT TO:<bob@remote.test>"]);
    assert!(received.try_recv().is_err());
}

/// Remove the user's account, and make another at the address if `remade`.
fn replace_account(root: &std::path::Path, remade: bool) {
    const USER: &str = "user@example.test";
    let db = root.parent().unwrap().join("accounts.sqlite");
    rmail_common::accounts::remove(&db, root, USER).unwrap();
    if remade {
        rmail_common::db::add_mailbox(&db, USER, Some("plain:secret"), None, None).unwrap();
        imap_state::init_account(root, "example.test", "user").unwrap();
    }
}

/// A phone knows messages by numbers without a UIDVALIDITY. After a restore
/// from a backup they must not be those of other messages.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_mistakes_nothing_after_a_restore() {
    use rmail_common::backup;
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let root = state.mail_root.clone();
    let deliver = |subject: &str| {
        let message = format!("Subject: {subject}\r\n\r\nhi");
        imap_state::deliver_message(&root, "example.test", "user", message.as_bytes()).unwrap();
    };
    let folders = folder_ids(&state).await;
    let (inbox, trash) = (folders["2"].clone(), folders["4"].clone());
    let (_, key) = exchange(&state, &inbox, "0", Vec::new()).await;
    deliver("in the backup");
    let (_, key) = exchange(&state, &inbox, &key, Vec::new()).await;
    let out = td.path().join("user.tar.zst");
    backup::create_account(&root, "user@example.test", &out).unwrap();
    deliver("came later");
    let (answer, key) = exchange(&state, &inbox, &key, Vec::new()).await;
    let later = answer
        .child("AirSync:Commands")
        .and_then(|commands| commands.child("AirSync:Add"))
        .and_then(|add| add.value("AirSync:ServerId"))
        .unwrap();

    let mail = root.clone();
    tokio::task::spawn_blocking(move || {
        backup::restore_account(&out, &mail, None, true).unwrap();
    })
    .await
    .unwrap();
    deliver("new");
    // What it has waiting to be sent names nothing any more.
    let moves = Element::new("Move:MoveItems").with(
        Element::new("Move:Move")
            .with(Element::text("Move:SrcMsgId", later))
            .with(Element::text("Move:SrcFldId", inbox.clone()))
            .with(Element::text("Move:DstFldId", trash)),
    );
    call(&state, "MoveItems", Some(&moves)).await;
    assert_eq!(stored(&state, "INBOX").len(), 2);
    assert!(stored(&state, "Trash").is_empty());
    let answer = call(
        &state,
        "Sync",
        Some(&sync_request(&inbox, &key, None, None)),
    )
    .await;
    let status = collection(&answer).value("AirSync:Status");
    assert_ne!(status.as_deref(), Some("1"));
    // It asks for the folders again, whichever key it has.
    for key in 1..5 {
        let request = Element::new("FolderHierarchy:FolderSync")
            .with(Element::text("FolderHierarchy:SyncKey", key.to_string()));
        let answer = call(&state, "FolderSync", Some(&request)).await;
        let status = answer.value("FolderHierarchy:Status");
        assert_eq!(status.as_deref(), Some("9"), "{key}");
    }
    let again = folder_ids(&state).await;
    assert_ne!(again["2"], inbox);
    let (_, key) = exchange(&state, &again["2"], "0", Vec::new()).await;
    let (answer, _) = exchange(&state, &again["2"], &key, Vec::new()).await;
    let added = answer.child("AirSync:Commands").unwrap();
    assert_eq!(added.children_named("AirSync:Add").count(), 2);
}

/// Nothing of a removed account's device is where the account was.
fn assert_no_device(root: &std::path::Path, remade: bool) {
    let maildir = imap_state::account_maildir(root, "example.test", "user");
    assert_eq!(maildir.exists(), remade);
    assert!(!maildir.join("rmail-eas.sqlite").exists());
    if remade {
        let sent = imap_state::load_folder(root, "example.test", "user", "Sent").unwrap();
        assert!(sent.1.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_accounts_devices_go_with_it() {
    for remade in [false, true] {
        // While a message of the device's is on its way.
        let td = tempfile::tempdir().unwrap();
        let (state, mut received) =
            sending_phone(&td, move |root| replace_account(root, remade)).await;
        let message = compose(
            "ComposeMail:SendMail",
            b"To: bob@remote.test\r\nSubject: Hi\r\n\r\nHi\r\n",
            None,
        );
        let answer = route(request("SendMail", Some(&message)), &state).await;
        assert_eq!(answer.status, 401);
        received.recv().await.unwrap();
        assert_no_device(&state.mail_root, remade);
        let kept = state.mail_root.join("removed-accounts/example.test");
        let kept = std::fs::read_dir(kept).unwrap().next().unwrap().unwrap();
        assert!(kept.path().join("Maildir/rmail-eas.sqlite").exists());

        // Between the sign-in and the end of the request.
        for command in ["FolderSync", "Ping", "SendMail"] {
            let td = tempfile::tempdir().unwrap();
            let state = phone(&td);
            let root = state.mail_root.clone();
            let mut late = request(command, None);
            *late.body_mut() = Body::from_stream(futures_util::stream::once(async move {
                replace_account(&root, remade);
                Ok::<_, std::io::Error>(axum::body::Bytes::new())
            }));
            assert_eq!(route(late, &state).await.status, 401, "{command}");
            assert_no_device(&state.mail_root, remade);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_name_for_the_zone_is_no_news_to_guests() {
    for name in [
        "Romance Standard Time",
        "/freeassociation.sourceforge.net/Europe/Paris",
    ] {
        name_the_zone(name).await;
    }
}

/// A phone sets a reminder for a meeting whose zone is called `name`.
async fn name_the_zone(name: &str) {
    use rmail_common::dav::store;
    let td = tempfile::tempdir().unwrap();
    let (state, mut received) = sending_phone(&td, |_| ()).await;
    let conn = rmail_common::jmap::store::open(&state.mail_root, "example.test", "user").unwrap();
    let default = store::default_calendar(&conn).unwrap();
    store::put(
        &conn,
        &default,
        "team.ics",
        &"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Romance Standard Time\r\n\
         BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n\
         BEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n\
         END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:team\r\nSEQUENCE:4\r\n\
         DTSTART;TZID=Romance Standard Time:20260113T090000\r\nDTEND;TZID=Romance Standard Time:20260113T100000\r\n\
         RRULE:FREQ=WEEKLY\r\nEXDATE;TZID=Romance Standard Time:20260120T090000\r\nSUMMARY:Team\r\n\
         ORGANIZER:mailto:user@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:user@example.test\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@remote.test\r\nLOCATION:Rue 1\\nParis\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            .replace("Romance Standard Time", name),
        &|_| true,
    )
    .unwrap()
    .unwrap();
    let calendar = folder_ids(&state).await["8"].clone();
    let (_, key) = exchange(&state, &calendar, "0", Vec::new()).await;
    let (first, key) = exchange(&state, &calendar, &key, Vec::new()).await;
    let mut data = first
        .child("AirSync:Commands")
        .and_then(|commands| commands.child("AirSync:Add"))
        .and_then(|add| add.child("AirSync:ApplicationData"))
        .unwrap()
        .clone();
    let change = |data: &Element| {
        vec![item(
            "AirSync:Change",
            ("AirSync:ServerId", "team.ics"),
            data.clone(),
        )]
    };
    let get = || {
        store::object(&conn, &default, "team.ics")
            .unwrap()
            .unwrap()
            .data
    };
    // A phone's reminder, busy state and privacy, with the place on the one
    // line that phones have.
    data.children.retain(|c| {
        ![
            "Calendar:Location",
            "Calendar:BusyStatus",
            "Calendar:Sensitivity",
        ]
        .iter()
        .any(|tag| c.is(tag))
    });
    for (tag, value) in [
        ("Calendar:Location", "Rue 1 Paris"),
        ("Calendar:Reminder", "30"),
        ("Calendar:BusyStatus", "0"),
        ("Calendar:Sensitivity", "2"),
    ] {
        data.push(Element::text(tag, value));
    }
    let (_, key) = exchange(&state, &calendar, &key, change(&data)).await;
    let now = get();
    assert!(
        now.contains("TRIGGER:-PT30M")
            && now.contains("LOCATION:Rue 1\\nParis\r\n")
            && now.contains("TRANSP:TRANSPARENT\r\nX-MICROSOFT-CDO-BUSYSTATUS:FREE\r\n")
            && now.contains("CLASS:PRIVATE\r\n")
            && now.contains("DTSTART;TZID=Europe/")
            && now.contains("SEQUENCE:4\r\n"),
        "{now}"
    );
    // The first that Bob hears of is the new title.
    data.children.retain(|c| !c.is("Calendar:Subject"));
    data.push(Element::text("Calendar:Subject", "Whole team"));
    exchange(&state, &calendar, &key, change(&data)).await;
    let (_, message) = received.recv().await.unwrap();
    assert!(
        message.contains("Subject: Invitation: Whole team"),
        "{message}"
    );
    assert!(received.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sent_message_without_a_copy_was_still_sent() {
    let td = tempfile::tempdir().unwrap();
    let (state, mut received) = sending_phone(&td, |root| {
        imap_state::set_storage_quota(root, "example.test", "user", Some(1)).unwrap();
    })
    .await;
    let message = compose(
        "ComposeMail:SendMail",
        b"To: bob@remote.test\r\nSubject: Hi\r\n\r\nHi\r\n",
        None,
    );
    let response = route(request("SendMail", Some(&message)), &state).await;
    assert_eq!((response.status, response.body.len()), (200, 0));
    assert!(received.recv().await.unwrap().1.contains("Subject: Hi"));
    imap_state::set_storage_quota(&state.mail_root, "example.test", "user", None).unwrap();
    assert!(stored(&state, "Sent").is_empty(), "there was no room");
}

fn search(name: &str, query: Element, range: Option<&str>) -> Element {
    let mut options = Element::new("Search:Options").with(
        Element::new("AirSyncBase:BodyPreference").with(Element::text("AirSyncBase:Type", "1")),
    );
    if let Some(range) = range {
        options.push(Element::text("Search:Range", range));
    }
    Element::new("Search:Search").with(
        Element::new("Search:Store")
            .with(Element::text("Search:Name", name))
            .with(query)
            .with(options),
    )
}

/// The store of a search's answer.
async fn found(state: &std::sync::Arc<crate::api::AppState>, request: &Element) -> Element {
    let answer = call(state, "Search", Some(request)).await;
    assert_eq!(answer.value("Search:Status").as_deref(), Some("1"));
    answer
        .child("Search:Response")
        .and_then(|response| response.child("Search:Store"))
        .unwrap()
        .clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn search_finds_mail_in_every_folder() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let root = &state.mail_root;
    for (folder, subject, text) in [
        ("INBOX", "Lunch", "See you at the harbour"),
        ("INBOX", "Invoice", "Nothing else"),
        ("Archive", "Boats in the Harbour", "x"),
        ("Archive/2025", "Old", "harbour dues"),
    ] {
        if folder != "INBOX"
            && !imap_state::folder_exists(root, "example.test", "user", folder).unwrap()
        {
            imap_state::create_folder(root, "example.test", "user", folder).unwrap();
        }
        let message = format!("From: ann@remote.test\r\nSubject: {subject}\r\n\r\n{text}\r\n");
        imap_state::append_message(
            root,
            "example.test",
            "user",
            folder,
            message.as_bytes(),
            Vec::new(),
        )
        .unwrap();
    }
    let text = |text: &str, more: Vec<Element>| {
        let mut all = Element::new("Search:And").with(Element::text("AirSync:Class", "Email"));
        all.children.extend(more);
        all.push(Element::text("Search:FreeText", text));
        Element::new("Search:Query").with(all)
    };
    let subjects = |store: &Element| {
        let mut subjects: Vec<String> = store
            .children_named("Search:Result")
            .filter_map(|result| result.child("Search:Properties"))
            .map(|data| data.value("Email:Subject").unwrap())
            .collect();
        subjects.sort();
        subjects
    };
    let all = found(
        &state,
        &search("Mailbox", text("HARBOUR", Vec::new()), None),
    )
    .await;
    assert_eq!(all.value("Search:Status").as_deref(), Some("1"));
    assert_eq!(subjects(&all), ["Boats in the Harbour", "Lunch", "Old"]);
    assert_eq!(all.value("Search:Total").as_deref(), Some("3"));
    assert_eq!(all.value("Search:Range").as_deref(), Some("0-2"));
    // A page of them.
    let page = found(
        &state,
        &search("Mailbox", text("harbour", Vec::new()), Some("1-1")),
    )
    .await;
    assert_eq!(subjects(&page).len(), 1);
    assert_eq!(page.value("Search:Range").as_deref(), Some("1-1"));
    assert_eq!(page.value("Search:Total").as_deref(), Some("3"));

    // Too short for the index: read from the messages.
    let short = found(&state, &search("Mailbox", text("du", Vec::new()), None)).await;
    assert_eq!(subjects(&short), ["Old"]);
    // One folder, and with those below it.
    let db =
        super::state::open(&imap_state::account_maildir(root, "example.test", "user")).unwrap();
    let archive = super::state::folder_id(&db, "Archive").unwrap();
    let only = || vec![Element::text("AirSync:CollectionId", archive.clone())];
    let one = found(&state, &search("Mailbox", text("harbour", only()), None)).await;
    assert_eq!(subjects(&one), ["Boats in the Harbour"]);
    let mut deep = search("Mailbox", text("harbour", only()), None);
    deep.children[0]
        .children
        .last_mut()
        .unwrap()
        .push(Element::new("Search:DeepTraversal"));
    assert_eq!(
        subjects(&found(&state, &deep).await),
        ["Boats in the Harbour", "Old"]
    );

    // A result is opened by its own id.
    let long = one
        .child("Search:Result")
        .unwrap()
        .value("Search:LongId")
        .unwrap();
    let fetch = Element::new("ItemOperations:ItemOperations").with(
        Element::new("ItemOperations:Fetch")
            .with(Element::text("ItemOperations:Store", "Mailbox"))
            .with(Element::text("Search:LongId", long.clone())),
    );
    let fetched = call(&state, "ItemOperations", Some(&fetch)).await;
    let fetched = fetched
        .child("ItemOperations:Response")
        .and_then(|r| r.child("ItemOperations:Fetch"))
        .unwrap();
    assert_eq!(fetched.value("Search:LongId"), Some(long));
    assert_eq!(
        fetched
            .child("ItemOperations:Properties")
            .and_then(|p| p.value("Email:Subject"))
            .as_deref(),
        Some("Boats in the Harbour")
    );

    // Nothing found, and what is refused.
    let none = found(
        &state,
        &search("Mailbox", text("zeppelin", Vec::new()), None),
    )
    .await;
    assert_eq!(none.value("Search:Status").as_deref(), Some("1"));
    assert_eq!(none.children_named("Search:Result").count(), 1);
    assert!(none.child("Search:Result").unwrap().children.is_empty());
    for (request, code) in [
        (
            search("Mailbox", text("x", Vec::new()), Some("0-5000")),
            "12",
        ),
        (
            search(
                "Mailbox",
                text("x", vec![Element::text("AirSync:CollectionId", "nope")]),
                None,
            ),
            "11",
        ),
        (search("DocumentLibrary", text("x", Vec::new()), None), "2"),
        (search("Mailbox", Element::new("Search:Query"), None), "2"),
    ] {
        let refused = found(&state, &request).await;
        assert_eq!(refused.value("Search:Status").as_deref(), Some(code));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn search_finds_people_where_the_domain_has_a_directory() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let people = async |name: &str| {
        let query = Element::text("Search:Query", name);
        let store = found(&state, &search("GAL", query, None)).await;
        assert_eq!(store.value("Search:Status").as_deref(), Some("1"));
        store
            .children_named("Search:Result")
            .filter_map(|result| result.child("Search:Properties"))
            .map(|person| person.value("GAL:EmailAddress").unwrap())
            .collect::<Vec<_>>()
    };
    let publish = |on: bool| {
        rmail_common::directory::set_enabled(&state.db_path, "example.test", on).unwrap();
    };
    assert!(people("user").await.is_empty(), "off by default");
    publish(true);
    rmail_common::directory::sync_all(&state.db_path, &state.mail_root).unwrap();
    assert_eq!(people("USE").await, ["user@example.test"]);
    assert!(people("ser").await.is_empty(), "only from the start");
    // Turned off again, it is closed at once.
    publish(false);
    assert!(people("user").await.is_empty());
}

#[tokio::test]
async fn only_commands_that_are_answered_are_advertised() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    for command in super::COMMANDS.split(',') {
        let response = route(request(command, None), &state).await;
        assert_ne!(response.status, 501, "{command}");
    }
    assert_eq!(
        route(request("ValidateCert", None), &state).await.status,
        501
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_legal_hold_refuses_deletions_one_by_one() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let root = &state.mail_root;
    for subject in ["Kept", "Read"] {
        let message = format!("From: ann@remote.test\r\nSubject: {subject}\r\n\r\nx\r\n");
        imap_state::deliver_message(root, "example.test", "user", message.as_bytes()).unwrap();
    }
    let inbox = folder_ids(&state).await["2"].clone();
    let (_, key) = exchange(&state, &inbox, "0", Vec::new()).await;
    let (first, key) = exchange(&state, &inbox, &key, Vec::new()).await;
    let ids: Vec<String> = first
        .child("AirSync:Commands")
        .unwrap()
        .children_named("AirSync:Add")
        .map(|add| add.value("AirSync:ServerId").unwrap())
        .collect();
    imap_state::set_legal_hold(root, "example.test", "user", true).unwrap();

    // A deletion for good, along with a change that is allowed.
    let delete =
        Element::new("AirSync:Delete").with(Element::text("AirSync:ServerId", ids[0].clone()));
    let read = item(
        "AirSync:Change",
        ("AirSync:ServerId", &ids[1]),
        Element::new("AirSync:ApplicationData").with(Element::text("Email:Read", "1")),
    );
    let mut request = sync_request(
        &inbox,
        &key,
        Some(
            Element::new("AirSync:Commands")
                .with(delete.clone())
                .with(read),
        ),
        None,
    );
    let sent = &mut request.children[0].children[0];
    sent.children.retain(|c| !c.is("AirSync:DeletesAsMoves"));
    sent.children
        .insert(2, Element::text("AirSync:DeletesAsMoves", "0"));
    let answer = call(&state, "Sync", Some(&request)).await;
    let answer = collection(&answer);
    assert_eq!(answer.value("AirSync:Status").as_deref(), Some("1"));
    let refused = answer
        .child("AirSync:Responses")
        .unwrap()
        .child("AirSync:Delete")
        .unwrap();
    assert_eq!(
        (
            refused.value("AirSync:ServerId"),
            refused.value("AirSync:Status").as_deref()
        ),
        (Some(ids[0].clone()), Some("6"))
    );
    // The device has removed it, so it gets it back.
    let back = answer.child("AirSync:Commands").unwrap();
    assert_eq!(back.children.len(), 1);
    assert_eq!(
        back.child("AirSync:Add").unwrap().value("AirSync:ServerId"),
        Some(ids[0].clone())
    );
    let messages = stored(&state, "INBOX");
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().any(|m| {
        ids[1].ends_with(&format!(":{}", m.uid)) && m.flags.iter().any(|f| f == "\\Seen")
    }));

    // To the Trash is no deletion.
    let key = answer.value("AirSync:SyncKey").unwrap();
    let (answer, _) = exchange(&state, &inbox, &key, vec![delete]).await;
    assert!(answer.child("AirSync:Responses").is_none(), "{answer:?}");
    assert_eq!(stored(&state, "INBOX").len(), 1);

    // Emptying a folder fails for that folder only.
    let empty = Element::new("ItemOperations:ItemOperations").with(
        Element::new("ItemOperations:EmptyFolderContents")
            .with(Element::text("AirSync:CollectionId", inbox.clone())),
    );
    let emptied = call(&state, "ItemOperations", Some(&empty)).await;
    assert_eq!(
        emptied
            .child("ItemOperations:Response")
            .and_then(|r| r.child("ItemOperations:EmptyFolderContents"))
            .and_then(|e| e.value("ItemOperations:Status"))
            .as_deref(),
        Some("16")
    );
    assert_eq!(stored(&state, "INBOX").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_under_a_legal_hold_can_be_edited_but_not_deleted() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let save = |id: Option<&str>, text: &str| {
        let (root, user) = (&state.mail_root, "user@example.test");
        match id {
            Some(id) => crate::notes::edit(root, user, "example.test", "user", id, text)
                .unwrap()
                .unwrap(),
            None => crate::notes::create(root, user, "example.test", "user", None, text).unwrap(),
        }
    };
    let note = save(None, "Milk");
    let notes = folder_ids(&state).await["10"].clone();
    let (_, key) = exchange(&state, &notes, "0", Vec::new()).await;
    let (_, key) = exchange(&state, &notes, &key, Vec::new()).await;
    imap_state::set_legal_hold(&state.mail_root, "example.test", "user", true).unwrap();
    let edited = save(Some(&note.id), "Milk and eggs");
    assert_eq!(edited.id, note.id);
    let all = crate::notes::list(&state.mail_root, "example.test", "user").unwrap();
    assert_eq!(all.len(), 1, "one version is the note");
    assert_eq!(
        stored(&state, "Trash").len(),
        1,
        "and the other is still there"
    );

    let (_, key) = exchange(&state, &notes, &key, Vec::new()).await;
    let delete =
        Element::new("AirSync:Delete").with(Element::text("AirSync:ServerId", note.id.clone()));
    let (answer, _) = exchange(&state, &notes, &key, vec![delete]).await;
    assert_eq!(
        answer
            .child("AirSync:Responses")
            .and_then(|r| r.child("AirSync:Delete"))
            .and_then(|d| d.value("AirSync:Status"))
            .as_deref(),
        Some("6")
    );
    assert!(
        answer
            .child("AirSync:Commands")
            .and_then(|c| c.child("AirSync:Add"))
            .is_some()
    );
}

/// Notes without an identifier have new names since an update. What the phone
/// did to one before it heard of that is not lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_note_under_its_old_name_can_be_edited_and_deleted() {
    let td = tempfile::tempdir().unwrap();
    let state = phone(&td);
    let root = &state.mail_root;
    let foreign = |folder: &str, text: &str| {
        let raw = format!("Subject: {text}\r\nContent-Type: text/plain\r\n\r\n{text}\r\n");
        let _ = imap_state::create_folder(root, "example.test", "user", folder);
        let stored = imap_state::append_message(
            root,
            "example.test",
            "user",
            folder,
            raw.as_bytes(),
            Vec::new(),
        );
        stored.unwrap().1
    };
    let texts = || {
        let notes = crate::notes::list(root, "example.test", "user").unwrap();
        let mut texts: Vec<String> = notes.into_iter().map(|note| note.text).collect();
        texts.sort();
        texts
    };
    let uids = ["Bread", "Milk", "Soap"].map(|text| foreign("Notes", text));
    let notes = folder_ids(&state).await["10"].clone();
    let (_, key) = exchange(&state, &notes, "0", Vec::new()).await;
    let (_, key) = exchange(&state, &notes, &key, Vec::new()).await;
    // As the phone knew them before the update.
    let db =
        super::state::open(&imap_state::account_maildir(root, "example.test", "user")).unwrap();
    let old = uids.map(|uid| (format!("m{uid}"), format!("Notes:{uid}")));
    let (device, snapshot): (String, String) = db
        .query_row(
            "SELECT device_id, snapshot FROM sync_state WHERE collection = 'notes'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(snapshot.contains("u."), "{snapshot}");
    let known: super::state::Items = old.iter().cloned().collect();
    super::state::save_items(&db, &device, "notes", key.parse().unwrap(), &known, None).unwrap();
    // Two folders have a message with this UID.
    assert_eq!(foreign("Notes/Home", "Paint"), uids[0]);

    let id = |name: &str| Element::text("AirSync:ServerId", name);
    let change = |name: &str, text: &str| {
        let body = Element::new("AirSyncBase:Body")
            .with(Element::text("AirSyncBase:Type", "1"))
            .with(Element::text("AirSyncBase:Data", text));
        Element::new("AirSync:Change")
            .with(id(name))
            .with(Element::new("AirSync:ApplicationData").with(body))
    };
    let commands = vec![
        change(&old[0].0, "Which one"),
        change(&old[1].0, "Milk and eggs"),
        Element::new("AirSync:Delete").with(id(&old[2].0)),
    ];
    let (answer, key) = exchange(&state, &notes, &key, commands).await;
    assert_eq!(texts(), ["Bread", "Milk and eggs", "Paint"]);
    let refused = answer.child("AirSync:Responses").unwrap();
    assert_eq!(refused.children.len(), 1);
    let refused = &refused.children[0];
    assert_eq!(
        refused.value("AirSync:ServerId").as_deref(),
        Some(&*old[0].0)
    );
    assert_eq!(refused.value("AirSync:Status").as_deref(), Some("8"));
    // The phone gets the new names, once.
    let commands = answer.child("AirSync:Commands").unwrap();
    assert_eq!(commands.children_named("AirSync:Delete").count(), 2);
    assert_eq!(commands.children_named("AirSync:Add").count(), 3);
    let (answer, _) = exchange(&state, &notes, &key, Vec::new()).await;
    assert!(answer.child("AirSync:Commands").is_none());
}
