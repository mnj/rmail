//! What the console sends is signed with the domain's key, as all other mail
//! is. Whether it is depends on how the program starts, so this starts it.

use base64::Engine;
use rmail_common::test_support::{BROKEN_PAIRS, Daemon, free_address, wait_for_tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn the_test_message_of_the_setup_guide_is_signed() {
    let address = free_address();
    let daemon = Daemon::start(
        env!("CARGO_BIN_EXE_rmail_web"),
        &[("admin", &address)],
        BROKEN_PAIRS[0],
    );
    let db = daemon.mail_path("../rmail.db");
    rmail_common::admin_setup::change(&db, "admin", "plain:test", false).unwrap();
    let ed25519 = rmail_common::dkim::Algorithm::Ed25519;
    rmail_common::dkim::add_key(&db, "example.test", "rmail", ed25519, None).unwrap();

    daemon.repair();
    let mut console = wait_for_tls(&daemon, &address).await;
    let body = r#"{"from":"alice@example.test","to":"me@example.net"}"#;
    let basic = base64::prelude::BASE64_STANDARD.encode("admin:test");
    let request = format!(
        "POST /api/setup-guide/test-message HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Basic {basic}\r\nX-Rmail-Admin: 1\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    console.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    let _ = console.read_to_string(&mut answer).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    let queue = daemon.mail_path("outbound/maildrop/queue");
    let message = std::fs::read_dir(queue)
        .unwrap()
        .map(|file| file.unwrap().path())
        .find(|path| path.extension().is_some_and(|it| it == "eml"))
        .unwrap();
    let message = std::fs::read_to_string(message).unwrap();
    assert!(message.contains("DKIM-Signature: "), "{message}");
    assert!(message.contains("d=example.test"), "{message}");

    // That it was sent is something an administrator did.
    let entries = rmail_common::activity::list(&db, &Default::default(), None, 10)
        .unwrap()
        .entries;
    let entry = entries.iter().find(|it| it.action == "message.test");
    let entry = entry.unwrap_or_else(|| panic!("{entries:#?}"));
    assert_eq!((&*entry.who, &*entry.via), ("admin", "script"));
    assert_eq!(entry.address.as_deref(), Some("127.0.0.1"));
}
