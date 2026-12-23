//! A certificate and key that cannot be used must not stop incoming mail,
//! and must not open a way to sign in over plaintext.

use rmail_common::test_support::{BROKEN_PAIRS, Daemon, connect, free_address, wait_for_tls};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

struct Client<S>(BufReader<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    async fn greeted(stream: S) -> Self {
        let mut client = Self(BufReader::new(stream));
        assert!(client.reply().await.starts_with("220 "));
        client
    }

    async fn reply(&mut self) -> String {
        let mut reply = String::new();
        loop {
            let start = reply.len();
            let read = self.0.read_line(&mut reply).await.unwrap();
            assert_ne!(read, 0, "closed after {reply:?}");
            if reply.as_bytes().get(start + 3) != Some(&b'-') {
                return reply;
            }
        }
    }

    async fn ask(&mut self, command: &str) -> String {
        let line = format!("{command}\r\n");
        self.0.get_mut().write_all(line.as_bytes()).await.unwrap();
        self.0.get_mut().flush().await.unwrap();
        self.reply().await
    }

    async fn deliver(&mut self) -> String {
        for command in ["MAIL FROM:<>", "RCPT TO:<alice@example.test>"] {
            let reply = self.ask(command).await;
            assert!(reply.starts_with("250 "), "{command}: {reply}");
        }
        assert!(self.ask("DATA").await.starts_with("354 "));
        self.ask("From: <bob@example.org>\r\nSubject: hello\r\n\r\nbody\r\n.")
            .await
    }
}

#[tokio::test]
async fn mail_arrives_without_a_usable_certificate_and_tls_returns_with_one() {
    for broken in BROKEN_PAIRS {
        let [mx, submission, smtps] = [(); 3].map(|()| free_address());
        let mut daemon = Daemon::start(
            env!("CARGO_BIN_EXE_rmail_smtpd"),
            &[
                ("smtp", &mx),
                ("submission", &submission),
                ("smtps", &smtps),
            ],
            broken,
        );

        let mut client = Client::greeted(connect(&mx).await).await;
        let offered = client.ask("EHLO client.example.org").await;
        assert!(!offered.contains("STARTTLS"), "{broken}: {offered}");
        assert!(!offered.contains("AUTH"), "{broken}: {offered}");
        let reply = client.deliver().await;
        assert!(reply.starts_with("250 "), "{broken}: {reply}");

        // "\0alice@example.test\0secret"
        let sign_in = "AUTH PLAIN AGFsaWNlQGV4YW1wbGUudGVzdABzZWNyZXQ=";
        let mut client = Client::greeted(connect(&submission).await).await;
        let offered = client.ask("EHLO client.example.org").await;
        assert!(!offered.contains("AUTH"), "{broken}: {offered}");
        for command in [
            sign_in,
            "AUTH SCRAM-SHA-256",
            "MAIL FROM:<alice@example.test>",
        ] {
            let reply = client.ask(command).await;
            assert!(reply.starts_with("530 "), "{broken}: {command}: {reply}");
        }

        let mut said = Vec::new();
        let _ = connect(&smtps).await.read_to_end(&mut said).await;
        assert!(said.is_empty(), "{broken}: plaintext on the SMTPS port");

        daemon.repair();
        let mut client = Client::greeted(wait_for_tls(&daemon, &smtps).await).await;
        assert!(
            client
                .ask("EHLO client.example.org")
                .await
                .contains("AUTH ")
        );
        assert!(client.ask(sign_in).await.starts_with("235 "), "{broken}");
        for address in [&mx, &submission] {
            let mut client = Client::greeted(connect(address).await).await;
            let offered = client.ask("EHLO client.example.org").await;
            assert!(offered.contains("STARTTLS"), "{broken}: {offered}");
        }
        assert!(daemon.is_running());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_reload_asked_for_during_the_start_does_not_end_the_service() {
    let address = free_address();
    let mut daemon =
        Daemon::start_with_early_hangup(env!("CARGO_BIN_EXE_rmail_smtpd"), &[("smtp", &address)]);
    connect(&address).await;
    assert!(daemon.is_running());
}
