//! Without a usable certificate the IMAP server runs, keeps the ports for
//! implicit TLS silent, and has TLS again once the pair is repaired.

use rmail_common::test_support::{BROKEN_PAIRS, Daemon, connect, free_address, wait_for_tls};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

#[tokio::test]
async fn tls_returns_with_a_repaired_certificate() {
    for broken in BROKEN_PAIRS {
        let [imap, imaps, pop3s] = [(); 3].map(|()| free_address());
        let mut daemon = Daemon::start(
            env!("CARGO_BIN_EXE_rmail_imapd"),
            &[("imap", &imap), ("imaps", &imaps), ("pop3s", &pop3s)],
            broken,
        );
        let greeting = |address: String| async move {
            let mut lines = BufReader::new(connect(&address).await).lines();
            let first = lines.next_line().await.unwrap().unwrap();
            first + &lines.next_line().await.unwrap().unwrap()
        };
        let greeted = greeting(imap.clone()).await;
        assert!(!greeted.contains("STARTTLS"), "{broken}: {greeted}");
        assert!(greeted.contains("LOGINDISABLED"), "{broken}: {greeted}");
        for address in [&imaps, &pop3s] {
            let mut said = Vec::new();
            let _ = connect(address).await.read_to_end(&mut said).await;
            assert!(said.is_empty(), "{broken}: plaintext on a TLS port");
        }

        daemon.repair();
        for address in [&imaps, &pop3s] {
            wait_for_tls(&daemon, address).await;
        }
        let greeted = greeting(imap).await;
        assert!(greeted.contains("STARTTLS"), "{broken}: {greeted}");
        assert!(daemon.is_running());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_reload_asked_for_during_the_start_does_not_end_the_service() {
    let address = free_address();
    let mut daemon =
        Daemon::start_with_early_hangup(env!("CARGO_BIN_EXE_rmail_imapd"), &[("imap", &address)]);
    connect(&address).await;
    assert!(daemon.is_running());
}
