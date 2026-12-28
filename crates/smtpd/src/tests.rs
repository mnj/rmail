//! Session-level tests driving `process_stream` over in-memory streams.
mod address_case;
mod inbound;
mod sieve;
mod storing;
mod unreadable;

use super::{
    ConnectionTrace, ReplyTraceState, ReplyTrackingStream, SmtpService, TRACKING_TEST_EVENTS,
    is_forwarded_recipient, parse_mail_from_arg, process_stream, received_header,
};
use crate::protocol;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
use rmail_common::config::{ScannerFailureAction, SecurityConfig};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::net::UnixListener;

async fn read_until<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R, needle: &str) -> String {
    let mut output = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read response");
        if line.is_empty() {
            return output;
        }
        output.push_str(&line);
        if line.contains(needle) {
            return output;
        }
    }
}

async fn oauth_introspection_server(
    body: &'static str,
) -> (String, tokio::task::JoinHandle<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut byte = [0_u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        let headers = String::from_utf8_lossy(&request);
        let length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then_some(value.trim())
            })
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let mut form = vec![0; length];
        stream.read_exact(&mut form).await.unwrap();
        stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(), body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        String::from_utf8(form).unwrap()
    });
    (format!("http://{address}/introspect"), task)
}

#[tokio::test]
async fn reply_tracking_counts_wire_bytes_and_stops_below_starttls() {
    let (server, mut client) = duplex(4096);
    let trace = ConnectionTrace {
        id: "reply-tracking-test".into(),
        local_addr: Some("192.0.2.10:25".parse().unwrap()),
        state: Arc::new(ReplyTraceState::default()),
    };
    trace.set_message_id(Some("message-reply-test".into()));
    let mut tracked = ReplyTrackingStream::new(
        Box::new(server),
        trace.clone(),
        Some("192.0.2.20:40000".parse().unwrap()),
    );

    client.write_all(b"NOOP\r\n").await.unwrap();
    let mut command = [0_u8; 6];
    tracked.read_exact(&mut command).await.unwrap();
    tracked.write_all(b"250-first line\r\n250 ").await.unwrap();
    tracked.write_all(b"2.0.0 OK\r\n").await.unwrap();
    tracked.flush().await.unwrap();
    let mut replies = vec![0_u8; 30];
    client.read_exact(&mut replies).await.unwrap();

    assert_eq!(trace.state.bytes_in.load(Ordering::Relaxed), 6);
    assert_eq!(trace.state.bytes_out.load(Ordering::Relaxed), 30);
    {
        let events = TRACKING_TEST_EVENTS.lock().unwrap();
        let replies = events
            .iter()
            .filter(|event| event.connection_id == "reply-tracking-test")
            .collect::<Vec<_>>();
        assert_eq!(replies.len(), 2);
        assert!(replies.iter().all(|event| event.smtp_code == Some(250)));
        assert!(
            replies
                .iter()
                .all(|event| event.message_id.as_deref() == Some("message-reply-test"))
        );
        assert_eq!(replies.last().unwrap().bytes_in, 6);
        assert_eq!(replies.last().unwrap().bytes_out, 30);
    }

    tracked.disable();
    tracked
        .write_all(b"encrypted transport bytes")
        .await
        .unwrap();
    assert_eq!(trace.state.bytes_out.load(Ordering::Relaxed), 30);
}

fn scram_client_final(password: &str, client_first_bare: &str, server_first: &str) -> String {
    scram_client_final_with_binding(password, client_first_bare, server_first, "biws")
}

fn scram_client_final_with_binding(
    password: &str,
    client_first_bare: &str,
    server_first: &str,
    channel_binding: &str,
) -> String {
    use hmac::Mac;
    use hmac::digest::KeyInit;
    use pbkdf2::pbkdf2;
    use sha2::{Digest, Sha256};

    type HmacSha256 = hmac::Hmac<Sha256>;
    let attribute = |name: &str| {
        server_first
            .split(',')
            .find_map(|part| part.strip_prefix(name))
            .expect("SCRAM attribute")
    };
    let salt = BASE64_ENGINE.decode(attribute("s=")).expect("salt");
    let iterations = attribute("i=").parse::<u32>().expect("iterations");
    let nonce = attribute("r=");
    let without_proof = format!("c={channel_binding},r={nonce}");
    let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
    let mut salted_password = [0u8; 32];
    pbkdf2::<HmacSha256>(password.as_bytes(), &salt, iterations, &mut salted_password)
        .expect("derive password");
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&salted_password).unwrap();
    mac.update(b"Client Key");
    let client_key = mac.finalize().into_bytes();
    let stored_key = Sha256::digest(client_key);
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&stored_key).unwrap();
    mac.update(auth_message.as_bytes());
    let signature = mac.finalize().into_bytes();
    let proof = client_key
        .iter()
        .zip(signature.iter())
        .map(|(left, right)| left ^ right)
        .collect::<Vec<_>>();
    format!("{without_proof},p={}", BASE64_ENGINE.encode(proof))
}

#[test]
fn forwarding_origin_is_scoped_to_the_current_smtp_transaction() {
    let recipients = HashMap::from([("remote@example.net".to_string(), 7_u64)]);
    assert!(is_forwarded_recipient(&recipients, "remote@example.net", 7));
    assert!(!is_forwarded_recipient(
        &recipients,
        "remote@example.net",
        8
    ));
    assert!(!is_forwarded_recipient(
        &recipients,
        "direct@example.net",
        7
    ));
}

fn setup_mailbox() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let td = tempfile::tempdir().expect("tempdir");
    let mail_root = td.path().join("mail");
    let db_path = td.path().join("config.db");
    rmail_common::db::init_db(&db_path).expect("init db");
    let scram =
        rmail_common::auth::create_scram_verifier("password", 4096).expect("SCRAM verifier");
    rmail_common::db::add_mailbox(
        &db_path,
        "user@example.test",
        Some("plain:password"),
        None,
        Some(&scram),
    )
    .expect("add mailbox");
    rmail_common::db::add_mailbox(
        &db_path,
        "postmaster@example.test",
        Some("plain:password"),
        None,
        None,
    )
    .expect("add postmaster mailbox");
    rmail_common::db::add_alias(
        &db_path,
        "team@example.test",
        &["user@example.test", "postmaster@example.test"],
    )
    .expect("add team alias");
    (td, mail_root, db_path)
}

async fn run_session(input: Vec<u8>, capacity: usize) -> (Vec<String>, tempfile::TempDir) {
    run_session_with_security(input, capacity, SecurityConfig::default()).await
}

async fn run_session_with_security(
    input: Vec<u8>,
    capacity: usize,
    security: SecurityConfig,
) -> (Vec<String>, tempfile::TempDir) {
    run_session_with_policy(input, capacity, security, false, SmtpService::Mta).await
}

async fn run_session_with_policy(
    input: Vec<u8>,
    capacity: usize,
    security: SecurityConfig,
    encrypted: bool,
    service: SmtpService,
) -> (Vec<String>, tempfile::TempDir) {
    let (td, mail_root, db_path) = setup_mailbox();
    run_prepared_session(
        input, capacity, security, encrypted, service, td, mail_root, db_path,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_prepared_session(
    input: Vec<u8>,
    capacity: usize,
    security: SecurityConfig,
    encrypted: bool,
    service: SmtpService,
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db_path: std::path::PathBuf,
) -> (Vec<String>, tempfile::TempDir) {
    run_prepared_session_from(
        input, capacity, security, encrypted, service, td, mail_root, db_path, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_prepared_session_from(
    input: Vec<u8>,
    capacity: usize,
    security: SecurityConfig,
    encrypted: bool,
    service: SmtpService,
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    peer: Option<std::net::SocketAddr>,
) -> (Vec<String>, tempfile::TempDir) {
    let (client, server) = duplex(capacity);
    let server_task = tokio::spawn(async move {
        process_stream(
            Box::new(server),
            mail_root.to_string_lossy().to_string(),
            None,
            Some(db_path.to_string_lossy().to_string()),
            peer,
            encrypted,
            false,
            true,
            Arc::new(security),
            service,
            None,
        )
        .await
    });

    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("greeting");
    // RFC 5321 section 4.2: the server's domain comes first.
    let expected_greeting = format!(
        "220 {} {} rMail ready\r\n",
        super::server_hostname(),
        if service == SmtpService::Lmtp {
            "LMTP"
        } else {
            "ESMTP"
        }
    );
    assert_eq!(line, expected_greeting);
    reader.get_mut().write_all(&input).await.expect("write");
    reader.get_mut().flush().await.expect("flush");

    let mut responses = Vec::new();
    loop {
        let mut resp = String::new();
        reader.read_line(&mut resp).await.expect("read response");
        if resp.is_empty() {
            break;
        }
        let is_bye = resp.starts_with("221 2.0.0 Bye");
        responses.push(resp);
        if is_bye {
            break;
        }
    }
    drop(reader);
    server_task.await.expect("join").expect("server");
    (responses, td)
}

#[tokio::test]
async fn submission_requires_tls_authentication_and_sender_ownership() {
    let (plaintext, _) = run_session_with_policy(
        b"EHLO localhost\r\nAUTH PLAIN =\r\nQUIT\r\n".to_vec(),
        4096,
        SecurityConfig::default(),
        false,
        SmtpService::Submission,
    )
    .await;
    assert!(
        plaintext
            .iter()
            .any(|line| line.starts_with("530 5.7.0 Must issue STARTTLS"))
    );

    let (encrypted, _) = run_session_with_policy(
            b"EHLO localhost\r\nMAIL FROM:<user@example.test>\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<other@example.test>\r\nMAIL FROM:<user@example.test>\r\nQUIT\r\n".to_vec(),
            8192,
            SecurityConfig::default(),
            true,
            SmtpService::Submission,
        )
        .await;
    assert!(
        encrypted
            .iter()
            .any(|line| line.starts_with("530 5.7.0 Authentication required"))
    );
    assert!(encrypted.iter().any(|line| line.starts_with("235 2.7.0")));
    assert!(
        encrypted
            .iter()
            .any(|line| line.starts_with("553 5.7.1 Sender address not owned"))
    );
    assert!(
        encrypted
            .iter()
            .any(|line| line.starts_with("250 2.1.0 Sender OK"))
    );
}

/// Mail for anywhere but a local mailbox, alias or catchall is refused unless
/// the client authenticated. Source routes and the percent hack name no other
/// destination, and TLS alone grants nothing.
/// A client that goes on after AUTH was refused sends the user name and the
/// password as commands.
#[tokio::test]
async fn credentials_sent_as_commands_are_not_recorded() {
    let lines = "EHLO c\r\nAUTH LOGIN\r\nTm90UmVjb3JkZWRVc2Vy\r\nTm90UmVjb3JkZWRQYXNz\r\n\
                 AUTH Tm90UmVjb3JkZWRQYXNz\r\nTm90UmVjb3JkZWRQYXNz now\r\nQUIT\r\n";
    let (responses, _td) = run_session(lines.as_bytes().to_vec(), 8192).await;
    assert!(responses.iter().any(|line| line.starts_with("538")));
    let events = TRACKING_TEST_EVENTS.lock().unwrap();
    let recorded = |text: &str| {
        let text = text.to_ascii_lowercase();
        events
            .iter()
            .any(|event| format!("{event:?}").to_ascii_lowercase().contains(&text))
    };
    assert!(recorded("unknown [20 bytes]"));
    assert!(!recorded("Tm90UmVjb3JkZWR"));
}

#[tokio::test]
async fn unauthenticated_clients_cannot_relay() {
    let input = b"EHLO localhost\r\nMAIL FROM:<sender@remote.test>\r\nRCPT TO:<victim@elsewhere.test>\r\nRCPT TO:<@example.test:victim@elsewhere.test>\r\nRCPT TO:<victim%elsewhere.test@example.test>\r\nDATA\r\nQUIT\r\n";
    for encrypted in [false, true] {
        let (responses, td) = run_session_with_policy(
            input.to_vec(),
            16 * 1024,
            SecurityConfig::default(),
            encrypted,
            SmtpService::Mta,
        )
        .await;
        assert_eq!(
            responses
                .iter()
                .filter(|line| line.starts_with("550 5.1.1 No such user"))
                .count(),
            3,
            "{responses:?}"
        );
        assert!(
            responses
                .iter()
                .any(|line| line.starts_with("503 5.5.1 RCPT required before DATA"))
        );
        assert!(!td.path().join("mail/outbound").exists());
    }

    let (lmtp, td) = run_session_with_policy(
        b"LHLO localhost\r\nMAIL FROM:<sender@remote.test>\r\nRCPT TO:<victim@elsewhere.test>\r\nQUIT\r\n".to_vec(),
        16 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Lmtp,
    )
    .await;
    assert!(
        lmtp.iter()
            .any(|line| line.starts_with("550 5.1.1 No such user")),
        "{lmtp:?}"
    );
    assert!(!td.path().join("mail/outbound").exists());
}

/// A session ends with the sign-in it was started with, also when only the
/// message was still to come.
#[tokio::test]
async fn a_signed_in_session_ends_when_the_password_changes() {
    async fn say(client: &mut BufReader<tokio::io::DuplexStream>, line: &str) -> String {
        client.get_mut().write_all(line.as_bytes()).await.unwrap();
        let mut reply = String::new();
        client.read_line(&mut reply).await.unwrap();
        reply
    }
    let (_td, mail_root, db_path) = setup_mailbox();
    // One that changes before a command, one before the end of the message.
    for during_data in [false, true] {
        let (client, server) = duplex(64 * 1024);
        let (root, db) = (
            mail_root.to_string_lossy().to_string(),
            db_path.to_string_lossy().to_string(),
        );
        let task = tokio::spawn(process_stream(
            Box::new(server),
            root,
            None,
            Some(db),
            None,
            true,
            false,
            true,
            Arc::new(SecurityConfig::default()),
            SmtpService::Submission,
            None,
        ));
        let mut client = BufReader::new(client);
        say(&mut client, "").await;
        client
            .get_mut()
            .write_all(b"EHLO localhost\r\n")
            .await
            .unwrap();
        loop {
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            if line.starts_with("250 ") {
                break;
            }
        }
        let signed_in = say(
            &mut client,
            "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n",
        );
        assert!(signed_in.await.starts_with("235"));
        // Nothing about this account.
        rmail_common::two_factor::create_app_password(&db_path, "user@example.test", "Phone")
            .unwrap();
        for command in [
            "MAIL FROM:<user@example.test>\r\n",
            "RCPT TO:<postmaster@example.test>\r\n",
        ] {
            assert!(say(&mut client, command).await.starts_with("250"));
        }
        if during_data {
            assert!(say(&mut client, "DATA\r\n").await.starts_with("354"));
        }
        assert_eq!(
            rmail_common::two_factor::revoke_app_passwords(&db_path, "user@example.test").unwrap(),
            1
        );
        let rest = match during_data {
            true => "From: user@example.test\r\nSubject: late\r\n\r\nbody\r\n.\r\n",
            false => "DATA\r\n",
        };
        let reply = say(&mut client, rest).await;
        assert!(reply.starts_with("421 4.7.0"), "{reply}");
        assert_eq!(say(&mut client, "").await, "", "closed");
        task.await.unwrap().unwrap();
        let delivered = rmail_common::imap_state::load_folder(
            &mail_root,
            "example.test",
            "postmaster",
            "INBOX",
        );
        assert!(delivered.map_or(true, |(_, messages)| messages.is_empty()));
    }
}

/// AUTH is offered on port 25 after STARTTLS. Signing in there allows relaying
/// as on the submission ports and is held to the same rules: the account's own
/// envelope sender and, when required, its own From address.
#[tokio::test]
async fn authenticating_on_port_25_keeps_the_submission_rules() {
    let input = String::from(
        "EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<ceo@elsewhere.test>\r\nMAIL FROM:<postmaster@example.test>\r\nMAIL FROM:<user@example.test>\r\nRCPT TO:<someone@elsewhere.test>\r\nDATA\r\nFrom: ceo@elsewhere.test\r\nSubject: spoof\r\n\r\nbody\r\n.\r\nQUIT\r\n",
    );
    let (responses, td) = run_session_with_policy(
        input.into_bytes(),
        16 * 1024,
        SecurityConfig {
            submission_require_from_alignment: true,
            ..SecurityConfig::default()
        },
        true,
        SmtpService::Mta,
    )
    .await;
    assert!(responses.iter().any(|line| line.starts_with("235 2.7.0")));
    assert_eq!(
        responses
            .iter()
            .filter(|line| line.starts_with("553 5.7.1 Sender address not owned"))
            .count(),
        2,
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.1.5 Recipient OK"))
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("553 5.7.1 From address not owned")),
        "{responses:?}"
    );
    assert!(!td.path().join("mail/outbound").exists());
}

/// RFC 3030 section 4.2: the octets of a refused BDAT chunk are discarded.
/// Left on the wire they would be read as commands.
#[tokio::test]
async fn refused_bdat_chunks_are_discarded() {
    let (responses, _td) = run_session(
        b"EHLO localhost\r\nBDAT 15 LAST\r\nVRFY smuggled\r\nMAIL FROM:<sender@remote.test>\r\nRCPT TO:<victim@elsewhere.test>\r\nBDAT 15 LAST\r\nVRFY smuggled\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("503 5.5.1 MAIL required before BDAT")),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("503 5.5.1 RCPT required before BDAT")),
        "{responses:?}"
    );
    assert!(
        !responses.iter().any(|line| line.starts_with("252 ")),
        "{responses:?}"
    );
    assert!(responses.last().unwrap().starts_with("221 2.0.0 Bye"));
}

/// The same whatever is wrong with the line, as long as it says how much comes.
#[tokio::test]
async fn chunks_of_malformed_bdat_lines_are_discarded() {
    let long = format!("BDAT 15 LAST{}\r\n", " ".repeat(600));
    let longer = format!("BDAT 15 LAST{}\r\n", " ".repeat(20_000));
    let lines: [&[u8]; 9] = [
        b"BDAT 15 FIRST\r\n",
        b"BDAT 15 LAST LAST\r\n",
        b"bdat 15 \xff\r\n",
        b"BDAT 15 LAST\n",
        b" BDAT 15\r\n",
        b"BDAT\t015 LAST x\r\n",
        b"BDAT 15 \0\r\n",
        long.as_bytes(),
        longer.as_bytes(),
    ];
    for transaction in [
        "",
        "MAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nBDAT 3\r\na\r\n",
    ] {
        for line in lines {
            let mut session = format!("EHLO localhost\r\n{transaction}").into_bytes();
            session.extend_from_slice(line);
            session.extend_from_slice(b"VRFY smuggled\r\nBDAT 0 LAST\r\nQUIT\r\n");
            let (responses, _td) = run_session(session, 64 * 1024).await;
            let line = String::from_utf8_lossy(&line[..line.len().min(20)]);
            assert!(
                !responses.iter().any(|line| line.starts_with("252 ")),
                "{line}: {responses:?}"
            );
            assert!(responses.last().unwrap().starts_with("221 "), "{line}");
        }
    }
}

/// Where the chunk ends is not known, or too far away.
#[tokio::test]
async fn a_chunk_that_cannot_be_discarded_ends_the_session() {
    for line in [
        "BDAT",
        "BDAT LAST",
        "BDAT -1",
        "BDAT 15LAST",
        "BDAT 99999999999999999999999",
        "BDAT 999999999999 LAST",
    ] {
        for transaction in ["", "MAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\n"] {
            let session =
                format!("EHLO localhost\r\n{transaction}{line}\r\nVRFY smuggled\r\nQUIT\r\n");
            let (responses, _td) = run_session(session.into_bytes(), 16 * 1024).await;
            assert!(
                responses.last().unwrap().starts_with('5'),
                "{line}: {responses:?}"
            );
        }
    }
}

/// A message that lost a chunk is not taken for a whole one.
#[tokio::test]
async fn a_malformed_chunk_ends_the_transaction() {
    let session = "EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\n\
                   BDAT 6\r\nA: b\r\nBDAT 6 FIRST\r\nC: d\r\nBDAT 8 LAST\r\n\r\nbody\r\nQUIT\r\n";
    let (responses, _td) = run_session(session.into(), 16 * 1024).await;
    let answered = |start: &str| responses.iter().any(|line| line.starts_with(start));
    assert!(answered("501 5.5.2 Syntax: BDAT"), "{responses:?}");
    assert!(
        answered("503 5.5.1 MAIL required before BDAT"),
        "{responses:?}"
    );
}

#[tokio::test]
async fn submission_xoauth2_authenticates_through_the_configured_authority() {
    let (introspection_url, introspection) =
        oauth_introspection_server(r#"{"active":true,"username":"user@example.test"}"#).await;
    let security = SecurityConfig {
        smtp_sasl_mechanisms: vec!["XOAUTH2".into()],
        oauth: Some(rmail_common::config::OAuthConfig {
            introspection_url,
            client_id: None,
            client_secret: None,
            required_scopes: Vec::new(),
            identity_claim: "username".into(),
            issuer: None,
            audience: None,
            timeout_ms: 2_000,
            allow_insecure_http: true,
        }),
        ..Default::default()
    };
    let response =
        BASE64_ENGINE.encode(b"user=user@example.test\x01auth=Bearer good-token\x01\x01");
    let (responses, _) = run_session_with_policy(
        format!("EHLO localhost\r\nAUTH XOAUTH2 {response}\r\nQUIT\r\n").into_bytes(),
        16 * 1024,
        security,
        true,
        SmtpService::Submission,
    )
    .await;
    assert!(responses.iter().any(|line| line.contains("AUTH XOAUTH2")));
    assert!(responses.iter().any(|line| line.starts_with("235 2.7.0")));
    assert_eq!(
        introspection.await.unwrap(),
        "token=good-token&token_type_hint=access_token"
    );
}

#[tokio::test]
async fn local_delivery_rejects_storage_quota_without_publishing_message() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::set_mailbox_quota(&db_path, "user@example.test", Some(5)).expect("set quota");
    let server_mail_root = mail_root.clone();
    let (client, server) = duplex(16 * 1024);
    let server_task = tokio::spawn(async move {
        process_stream(
            Box::new(server),
            server_mail_root.to_string_lossy().to_string(),
            None,
            Some(db_path.to_string_lossy().to_string()),
            None,
            false,
            false,
            true,
            Arc::new(SecurityConfig::default()),
            SmtpService::Mta,
            None,
        )
        .await
    });
    let mut reader = BufReader::new(client);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.expect("greeting");
    reader
            .get_mut()
            .write_all(
                b"EHLO sender.example\r\nMAIL FROM:<sender@sender.example>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: too large\r\n\r\n123456\r\n.\r\nQUIT\r\n",
            )
            .await
            .expect("commands");
    reader.get_mut().flush().await.expect("flush");
    let responses = read_until(&mut reader, "221 2.0.0 Bye").await;
    assert!(responses.contains("452 4.2.2 Mailbox storage limit exceeded"));
    server_task.await.expect("join").expect("server");
    assert_eq!(
        rmail_common::imap_state::storage_quota(mail_root.as_path(), "example.test", "user")
            .expect("quota state"),
        (0, Some(5))
    );
    drop(td);
}

#[tokio::test]
async fn submission_option_enforces_visible_from_for_data_and_bdat() {
    let security = SecurityConfig {
        submission_require_from_alignment: true,
        ..SecurityConfig::default()
    };
    let auth = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let transaction = "MAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\n";

    let data_input = format!(
        "EHLO localhost\r\n{auth}{transaction}DATA\r\nFrom: Other <other@example.test>\r\nSubject: forged\r\n\r\nbody\r\n.\r\n{transaction}DATA\r\nFrom: User <user@example.test>\r\nSubject: aligned\r\n\r\nbody\r\n.\r\nQUIT\r\n"
    );
    let (data_responses, _) = run_session_with_policy(
        data_input.into_bytes(),
        16 * 1024,
        security.clone(),
        true,
        SmtpService::Submission,
    )
    .await;
    assert!(data_responses.iter().any(|line| {
        line.starts_with("553 5.7.1 From address not owned by authenticated user")
    }));
    assert!(
        data_responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 Message accepted"))
    );

    let message = b"From: Other <other@example.test>\r\nSubject: forged\r\n\r\nbody\r\n";
    let mut bdat_input = format!(
        "EHLO localhost\r\n{auth}{transaction}BDAT {} LAST\r\n",
        message.len()
    )
    .into_bytes();
    bdat_input.extend_from_slice(message);
    bdat_input.extend_from_slice(b"QUIT\r\n");
    let (bdat_responses, _) = run_session_with_policy(
        bdat_input,
        16 * 1024,
        security,
        true,
        SmtpService::Submission,
    )
    .await;
    assert!(bdat_responses.iter().any(|line| {
        line.starts_with("553 5.7.1 From address not owned by authenticated user")
    }));
}

#[tokio::test]
async fn submitters_may_send_as_their_aliases() {
    let security = SecurityConfig {
        submission_require_from_alignment: true,
        ..SecurityConfig::default()
    };
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_alias(&db_path, "sales@example.test", &["user@example.test"]).unwrap();
    rmail_common::db::add_alias(&db_path, "boss@example.test", &["other@example.test"]).unwrap();
    let auth = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let input = format!(
        "EHLO localhost\r\n{auth}\
         MAIL FROM:<boss@example.test>\r\n\
         MAIL FROM:<Sales@example.test>\r\nRCPT TO:<user@example.test>\r\n\
         DATA\r\nFrom: Sales <sales@example.test>\r\nSubject: as alias\r\n\r\nbody\r\n.\r\nQUIT\r\n"
    );
    let (responses, _td) = run_prepared_session(
        input.into_bytes(),
        16 * 1024,
        security,
        true,
        SmtpService::Submission,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("553 5.7.1 Sender address not owned")),
        "someone else's alias is refused: {responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
}

#[tokio::test]
async fn futurerelease_holds_submitted_mail_until_its_time() {
    crate::enable_future_release();
    let auth = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let input = format!(
        "EHLO localhost\r\n{auth}\
         MAIL FROM:<user@example.test> HOLDFOR=3600\r\nRCPT TO:<someone@remote.test>\r\n\
         RCPT TO:<user@example.test>\r\nDATA\r\nFrom: user@example.test\r\nSubject: later\r\n\r\nbody\r\n.\r\n\
         MAIL FROM:<user@example.test> HOLDFOR=999999999\r\n\
         MAIL FROM:<user@example.test> HOLDFOR=1 HOLDUNTIL=2030-01-01T00:00:00Z\r\n\
         MAIL FROM:<user@example.test> REQUIRETLS HOLDFOR=60\r\nQUIT\r\n"
    );
    let (responses, td) = run_session_with_policy(
        input.into_bytes(),
        16 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Submission,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250-FUTURERELEASE 2592000 ")),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 Message held until"))
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("501 5.5.4 Release time is beyond"))
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("501 5.5.2 Syntax"))
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("501 5.5.4 FUTURERELEASE cannot"))
    );
    // Nothing is delivered or queued until the release.
    assert_eq!(inbox(&td), 0);
    assert!(queued_eml(&td).is_empty());
    let mail_root = td.path().join("mail");
    assert!(
        rmail_common::hold::due(&mail_root, chrono::Utc::now().timestamp())
            .unwrap()
            .is_empty()
    );
    let held = rmail_common::hold::due(&mail_root, chrono::Utc::now().timestamp() + 7200).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].user, "user@example.test");
    assert_eq!(
        held[0].recipients,
        ["someone@remote.test", "user@example.test"]
    );

    // The MTA service does not offer it.
    let (responses, _) = run_session_with_policy(
        b"EHLO localhost\r\nMAIL FROM:<a@remote.test> HOLDFOR=60\r\nQUIT\r\n".to_vec(),
        16 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
    )
    .await;
    assert!(!responses.iter().any(|line| line.contains("FUTURERELEASE")));
    assert!(responses.iter().any(|line| line.starts_with("555 5.5.4")));
}

#[tokio::test]
async fn command_rate_limit_closes_abusive_sessions() {
    let security = SecurityConfig {
        smtp_max_commands_per_minute: 2,
        ..SecurityConfig::default()
    };
    let (responses, _) = run_session_with_security(
        b"EHLO localhost\r\nNOOP\r\nNOOP\r\n".to_vec(),
        4096,
        security,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("421 4.7.0 Command rate limit"))
    );
}

#[test]
fn submission_message_quota_is_account_keyed() {
    let first = "quota-first@example.test";
    let second = "quota-second@example.test";
    assert!(super::submission_quota_available(first, 1));
    super::record_submission_message(first, 0, 0);
    assert!(!super::submission_quota_available(first, 1));
    assert!(super::submission_quota_available(second, 1));
}

#[test]
fn connection_rate_limit_is_source_keyed() {
    let first: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let second: std::net::IpAddr = "192.0.2.11".parse().unwrap();
    assert!(super::accept_connection_from(first, 1));
    assert!(!super::accept_connection_from(first, 1));
    assert!(super::accept_connection_from(second, 1));
}

async fn run_encrypted_session(input: Vec<u8>, capacity: usize) -> Vec<String> {
    let (_td, mail_root, db_path) = setup_mailbox();
    let (client, server) = duplex(capacity);
    let server_task = tokio::spawn(async move {
        process_stream(
            Box::new(server),
            mail_root.to_string_lossy().to_string(),
            None,
            Some(db_path.to_string_lossy().to_string()),
            None,
            true,
            false,
            true,
            Arc::new(SecurityConfig::default()),
            SmtpService::Mta,
            None,
        )
        .await
    });
    let mut reader = BufReader::new(client);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.expect("greeting");
    reader.get_mut().write_all(&input).await.expect("commands");
    reader.get_mut().flush().await.expect("flush");
    let mut responses = Vec::new();
    loop {
        let mut response = String::new();
        reader.read_line(&mut response).await.expect("response");
        if response.is_empty() {
            break;
        }
        let finished = response.starts_with("221 ");
        responses.push(response);
        if finished {
            break;
        }
    }
    server_task.await.expect("join").expect("server");
    responses
}

async fn read_clamav_stream<S: AsyncReadExt + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut command = vec![0u8; b"zINSTREAM\0".len()];
    stream.read_exact(&mut command).await.expect("command");
    assert_eq!(command, b"zINSTREAM\0");
    let mut body = Vec::new();
    loop {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.expect("chunk len");
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            break;
        }
        let start = body.len();
        body.resize(start + len, 0);
        stream.read_exact(&mut body[start..]).await.expect("chunk");
    }
    body
}

#[test]
fn parse_mail_from_accepts_null_sender() {
    assert_eq!(parse_mail_from_arg("MAIL FROM:<>"), Some(None));
}

#[test]
fn parse_mail_from_accepts_normal_address() {
    assert_eq!(
        parse_mail_from_arg("MAIL FROM:<User@Example.com>"),
        Some(Some("User@example.com".to_string()))
    );
}

#[test]
fn received_trace_identifies_smtp_transport_and_authentication_phase() {
    let smtp = String::from_utf8(received_header(
        None,
        Some("client"),
        SmtpService::Mta,
        false,
        false,
        false,
        None,
    ))
    .unwrap();
    assert!(smtp.contains(" with SMTP;"));
    let submission = String::from_utf8(received_header(
        None,
        Some("client"),
        SmtpService::Submission,
        true,
        true,
        true,
        None,
    ))
    .unwrap();
    assert!(submission.contains(" with ESMTPSA;"));
    assert!(!submission.contains(" id local"));
    let lmtp = String::from_utf8(received_header(
        None,
        Some("local-mta"),
        SmtpService::Lmtp,
        true,
        false,
        false,
        None,
    ))
    .unwrap();
    assert!(lmtp.contains(" with LMTP;"));
    let urgent = String::from_utf8(received_header(
        None,
        Some("client"),
        SmtpService::Submission,
        true,
        true,
        true,
        Some(4),
    ))
    .unwrap();
    assert!(urgent.contains(" with ESMTPSA PRIORITY 4;"));
}

#[tokio::test]
async fn smtp_data_preserves_non_utf8_bytes() {
    let (responses, td) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<> BODY=8BITMIME\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbinary:\xff\r\n.\r\nQUIT\r\n".to_vec(),
            16 * 1024,
        )
        .await;
    assert!(responses.iter().any(|r| r.starts_with("250 ")));
    assert!(responses.iter().any(|r| r.starts_with("221 2.0.0 Bye")));

    let delivered_dir = td.path().join("mail/example.test/user/Maildir/new");
    let entries: Vec<_> = std::fs::read_dir(&delivered_dir)
        .expect("read maildir")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(entries.len(), 1);
    let body = std::fs::read(&entries[0]).expect("read message");
    let expected = format!(
        "\r\nReceived: from localhost by {} (rMail) with ESMTP;",
        super::server_hostname()
    );
    assert!(body.starts_with(b"Return-Path: <>\r\n"));
    assert!(
        body.windows(expected.len())
            .any(|window| window == expected.as_bytes())
    );
    assert!(body.windows(8).any(|w| w == b"binary:\xff"));
    assert!(Path::new(&entries[0]).exists());
}

#[tokio::test]
async fn data_enforces_8bitmime_smtputf8_and_binarymime_declarations() {
    // Undeclared 8-bit content is refused from this server's own users; what
    // other servers send is in `inbound`.
    let (seven_bit, seven_bit_td) = run_session_with_policy(
            b"EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody:\xff\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
            SecurityConfig::default(),
            true,
            SmtpService::Submission,
        )
        .await;
    assert!(
        seven_bit
            .iter()
            .any(|response| response.starts_with("554 5.6.3 8-bit content"))
    );
    assert!(
        !seven_bit_td
            .path()
            .join("mail/example.test/user/Maildir/new")
            .exists()
    );

    let (utf8_header, utf8_header_td) = run_session_with_policy(
            b"EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<user@example.test> BODY=8BITMIME\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: h\xff\r\n\r\nbody\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
            SecurityConfig::default(),
            true,
            SmtpService::Submission,
        )
        .await;
    assert!(
        utf8_header
            .iter()
            .any(|response| response.starts_with("554 5.6.7 UTF-8 headers"))
    );
    assert!(
        !utf8_header_td
            .path()
            .join("mail/example.test/user/Maildir/new")
            .exists()
    );

    let (binary, binary_td) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<> BODY=8BITMIME SMTPUTF8\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbin:\0\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        binary
            .iter()
            .any(|response| response.starts_with("554 5.6.3 NUL requires BINARYMIME"))
    );
    assert!(
        !binary_td
            .path()
            .join("mail/example.test/user/Maildir/new")
            .exists()
    );

    let (accepted, accepted_td) = run_session(
            "EHLO localhost\r\nMAIL FROM:<> BODY=8BITMIME SMTPUTF8\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: héj\r\n\r\nbody: ø\r\n.\r\nQUIT\r\n"
                .as_bytes()
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(accepted.iter().any(|response| response.starts_with("250 ")));
    assert_eq!(
        std::fs::read_dir(
            accepted_td
                .path()
                .join("mail/example.test/user/Maildir/new")
        )
        .expect("maildir")
        .count(),
        1
    );
}

#[tokio::test]
async fn bdat_accepts_multiple_binary_chunks_and_data_cannot_mix_with_them() {
    let first = b"Subject: binary\r\n\r\npart";
    let second = b"\0two\r\n";
    let mut commands = format!(
            "EHLO localhost\r\nMAIL FROM:<> BODY=BINARYMIME\r\nRCPT TO:<user@example.test>\r\nBDAT {}\r\n",
            first.len()
        )
        .into_bytes();
    commands.extend_from_slice(first);
    commands.extend_from_slice(format!("BDAT {} LAST\r\n", second.len()).as_bytes());
    commands.extend_from_slice(second);
    commands.extend_from_slice(b"QUIT\r\n");

    let (responses, td) = run_session(commands, 16 * 1024).await;
    assert!(
        responses
            .iter()
            .any(|response| response.contains("BDAT chunk received"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.contains("Message accepted"))
    );
    let delivered_dir = td.path().join("mail/example.test/user/Maildir/new");
    let path = std::fs::read_dir(delivered_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let delivered = std::fs::read(path).unwrap();
    assert!(
        delivered
            .windows(first.len() + second.len())
            .any(|window| { window == [first.as_slice(), second.as_slice()].concat().as_slice() })
    );

    let (mixed, _) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nBDAT 0\r\nDATA\r\nRSET\r\nQUIT\r\n".to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        mixed
            .iter()
            .any(|response| response.contains("DATA not permitted after BDAT"))
    );
}

#[tokio::test]
async fn envelope_extensions_accept_dsn_and_classify_other_errors() {
    let (responses, _td) = run_session(
            b"HELO localhost\r\nMAIL FROM:<a@example.test> SIZE=1\r\nEHLO localhost\r\nMAIL FROM:<a@example.test> UNKNOWN=x\r\nMAIL FROM:<a..b@example.test>\r\nMAIL FROM:<a@example.test> ENVID=job+207 RET=FULL\r\nRCPT TO:<user@example.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;alias+40example.test\r\nRCPT TO:<user@example.test> UNKNOWN=x\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("555 5.5.4 ESMTP parameters require EHLO"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("555 5.5.4 Unsupported MAIL FROM parameter"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("501 5.5.2 Syntax: MAIL FROM"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("555 5.5.4 Unsupported RCPT TO parameter"))
    );
    assert!(responses.iter().any(|response| response == "250-DSN\r\n"));
    // RFC 9422, with the default smtp_max_recipients.
    assert!(
        responses
            .iter()
            .any(|response| response == "250-LIMITS RCPTMAX=100\r\n"),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .filter(|response| response.starts_with("250 2.1."))
            .count()
            >= 2
    );
}

#[tokio::test]
async fn local_delivery_honors_requested_success_dsn_with_null_reverse_path() {
    let (responses, td) = run_session_with_policy(
            b"EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<user@example.test> ENVID=job+207 RET=HDRS\r\nRCPT TO:<postmaster@example.test> NOTIFY=SUCCESS ORCPT=rfc822;alias+40example.test\r\nDATA\r\nSubject: delivered\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
            SecurityConfig::default(),
            true,
            SmtpService::Submission,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 Message accepted"))
    );
    let queue = td.path().join("mail/outbound/maildrop/queue");
    let dsn_path = std::fs::read_dir(queue)
        .unwrap()
        .find_map(|entry| {
            let path = entry.ok()?.path();
            (path.extension().and_then(|ext| ext.to_str()) == Some("eml")).then_some(path)
        })
        .expect("success DSN queued");
    let dsn = std::fs::read_to_string(dsn_path).unwrap();
    let envelope = "X-RMail-Own-Report: yes\r\nX-RMail-Envelope-To: user@example.test\r\n\r\n";
    assert!(dsn.starts_with(envelope), "{dsn}");
    assert!(dsn.contains("Subject: Delivery Status Notification (Success)\r\n"));
    assert!(dsn.contains("Original-Envelope-Id: job 7\r\n"));
    assert!(dsn.contains("Original-Recipient: rfc822; alias@example.test\r\n"));
    assert!(dsn.contains("Action: delivered\r\nStatus: 2.0.0\r\n"));
}

/// Every queued message addressed to `recipient`, metadata included.
fn queued_for(td: &tempfile::TempDir, recipient: &str) -> Vec<String> {
    let Ok(queue) = std::fs::read_dir(td.path().join("mail/outbound/maildrop/queue")) else {
        return Vec::new();
    };
    queue
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .filter(|message| message.contains(&format!("X-RMail-Envelope-To: {recipient}\r\n")))
        .collect()
}

/// An unauthenticated client can write any address into MAIL FROM, so it gets
/// no success report (it would be mail sent to an address of its choosing),
/// and what it has forwarded is marked so a bounce returns headers only.
#[tokio::test]
async fn unauthenticated_senders_get_no_success_dsn_and_are_marked_unverified() {
    let (responses, td) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<victim@remote.test> ENVID=job+207 RET=FULL\r\nRCPT TO:<user@example.test> NOTIFY=SUCCESS ORCPT=rfc822;alias+40example.test\r\nDATA\r\nSubject: delivered\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    assert!(queued_for(&td, "victim@remote.test").is_empty());

    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_alias(&db_path, "forward@example.test", &["one@example.net"]).unwrap();
    rmail_common::db::add_alias(&db_path, "onward@example.test", &["two@example.net"]).unwrap();
    let (responses, td) = run_prepared_session(
            b"EHLO localhost\r\nMAIL FROM:<victim@remote.test> RET=FULL\r\nRCPT TO:<forward@example.test> NOTIFY=SUCCESS,FAILURE\r\nRCPT TO:<onward@example.test> NOTIFY=SUCCESS\r\nDATA\r\nFrom: victim@remote.test\r\nSubject: forwarded\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            32 * 1024,
            SecurityConfig::default(),
            false,
            SmtpService::Mta,
            td,
            mail_root,
            db_path,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let one = queued_for(&td, "one@example.net");
    assert_eq!(one.len(), 1);
    assert!(
        one[0].contains("X-RMail-Unverified-Sender: yes\r\n"),
        "{}",
        one[0]
    );
    assert!(
        one[0].contains("X-RMail-DSN-Notify: FAILURE\r\n"),
        "{}",
        one[0]
    );
    // SUCCESS alone leaves nothing to report.
    let two = queued_for(&td, "two@example.net");
    assert_eq!(two.len(), 1);
    assert!(
        two[0].contains("X-RMail-DSN-Notify: NEVER\r\n"),
        "{}",
        two[0]
    );

    // An authenticated sender's mail is not marked.
    let (responses, td) = run_session_with_policy(
            b"EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<user@example.test>\r\nRCPT TO:<friend@example.net> NOTIFY=SUCCESS\r\nDATA\r\nFrom: user@example.test\r\nSubject: relayed\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            32 * 1024,
            SecurityConfig::default(),
            true,
            SmtpService::Submission,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let relayed = queued_for(&td, "friend@example.net");
    assert_eq!(relayed.len(), 1);
    assert!(
        !relayed[0].contains("X-RMail-Unverified-Sender"),
        "{}",
        relayed[0]
    );
    assert!(
        relayed[0].contains("X-RMail-DSN-Notify: SUCCESS\r\n"),
        "{}",
        relayed[0]
    );
}

#[tokio::test]
async fn bare_postmaster_forward_path_resolves_to_local_postmaster_mailbox() {
    let (responses, td) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<Postmaster>\r\nDATA\r\nSubject: postmaster\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 "))
    );
    assert_eq!(
        std::fs::read_dir(td.path().join("mail/example.test/postmaster/Maildir/new"))
            .expect("postmaster maildir")
            .count(),
        1
    );
}

#[tokio::test]
async fn multi_target_alias_emits_one_rcpt_reply_and_delivers_atomically() {
    let (responses, td) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<team@example.test>\r\nDATA\r\nSubject: team\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    for expected in [
        "250 2.1.0 Sender OK",
        "250 2.1.5 Recipient OK",
        "250 2.0.0 Message accepted",
    ] {
        assert_eq!(
            responses
                .iter()
                .filter(|response| response.starts_with(expected))
                .count(),
            1,
            "{expected}"
        );
    }
    for localpart in ["user", "postmaster"] {
        assert_eq!(
            std::fs::read_dir(
                td.path()
                    .join(format!("mail/example.test/{localpart}/Maildir/new"))
            )
            .expect("alias target maildir")
            .count(),
            1
        );
    }
}

#[tokio::test]
async fn remote_alias_is_arc_sealed_before_queue_publication() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_alias(&db_path, "forward@example.test", &["recipient@example.net"])
        .unwrap();
    rmail_common::dkim::add_key(
        &db_path,
        "forwarder.example",
        "arc1",
        rmail_common::dkim::Algorithm::Rsa,
        Some(include_str!("../testdata/arc-test-key.pem")),
    )
    .unwrap();
    rmail_common::dkim::set_arc_key(&db_path, Some(("forwarder.example", "arc1"))).unwrap();

    let (responses, td) = run_prepared_session(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<forward@example.test>\r\nDATA\r\nFrom: sender@localhost\r\nTo: forward@example.test\r\nSubject: forwarded\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            32 * 1024,
            SecurityConfig::default(),
            false,
            SmtpService::Mta,
            td,
            mail_root,
            db_path,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let queue = td.path().join("mail/outbound/maildrop/queue");
    // The spool also holds a .eml.json control sidecar; directory order is unspecified.
    let queued = std::fs::read_dir(queue)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .find(|path| path.extension().is_some_and(|ext| ext == "eml"))
        .expect("forwarded queue entry");
    let message = std::fs::read_to_string(queued).unwrap();
    assert_eq!(message.matches("ARC-Seal: i=1;").count(), 1, "{message}");
    assert_eq!(message.matches("ARC-Message-Signature: i=1;").count(), 1);
    assert_eq!(
        message.matches("ARC-Authentication-Results: i=1;").count(),
        1
    );
}

#[tokio::test]
async fn lmtp_requires_lhlo_and_reports_each_recipient_delivery() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_alias(
        &db_path,
        "remote-alias@example.test",
        &["recipient@example.net"],
    )
    .unwrap();
    rmail_common::db::set_mailbox_quota(&db_path, "postmaster@example.test", Some(1)).unwrap();
    let (responses, td) = run_prepared_session(
            b"EHLO localhost\r\nLHLO localhost\r\nMAIL FROM:<sender@example.test>\r\nRCPT TO:<user@example.test>\r\nRCPT TO:<postmaster@example.test>\r\nRCPT TO:<remote-alias@example.test>\r\nDATA\r\nFrom: sender@example.test\r\nSubject: LMTP\r\n\r\nmessage\r\n.\r\nQUIT\r\n"
                .to_vec(),
            32 * 1024,
            SecurityConfig::default(),
            false,
            SmtpService::Lmtp,
            td,
            mail_root,
            db_path,
        )
        .await;

    assert!(
        responses
            .iter()
            .any(|line| line == "500 5.5.1 LMTP requires LHLO\r\n")
    );
    let hello = format!("250-{} Hello localhost\r\n", super::server_hostname());
    assert!(responses.contains(&hello));
    assert!(
        responses
            .iter()
            .any(|line| { line == "250 2.1.5 Delivered <user@example.test>\r\n" })
    );
    assert!(
        responses
            .iter()
            .any(|line| { line == "550 5.1.1 LMTP alias has a non-local target\r\n" })
    );
    assert!(responses.iter().any(|line| {
        line == "452 4.2.2 Mailbox storage limit exceeded <postmaster@example.test>\r\n"
    }));
    assert_eq!(
        std::fs::read_dir(td.path().join("mail/example.test/user/Maildir/new"))
            .unwrap()
            .count(),
        1
    );
    assert!(!td.path().join("mail/outbound/maildrop/queue").exists());
}

#[tokio::test]
async fn disabled_scanners_preserve_delivery() {
    let (responses, td) = run_session_with_security(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n".to_vec(),
            16 * 1024,
            SecurityConfig {
                clamav_enabled: false,
                rspamd_enabled: false,
                ..SecurityConfig::default()
            },
        )
        .await;
    assert!(responses.iter().any(|r| r.starts_with("250 ")));
    let delivered_dir = td.path().join("mail/example.test/user/Maildir/new");
    assert_eq!(
        std::fs::read_dir(delivered_dir).expect("maildir").count(),
        1
    );
}

/// A delivery that waits for the mailbox must not stop the other sessions,
/// which on this runtime share one thread with it.
#[tokio::test]
async fn a_delivery_waiting_for_the_mailbox_does_not_stop_other_sessions() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::imap_state::init_account(&mail_root, "example.test", "user").unwrap();
    let state = rmail_common::imap_state::state_db_path(&mail_root, "example.test", "user");
    let writer = rmail_common::sqlite_pool::connection(&state).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let delivery = tokio::spawn(run_prepared_session(
        b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n".to_vec(),
        16 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    ));
    let mut longest = std::time::Duration::ZERO;
    let started = std::time::Instant::now();
    while started.elapsed() < std::time::Duration::from_secs(3) {
        let slept = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        longest = longest.max(slept.elapsed());
    }
    assert!(!delivery.is_finished(), "the delivery did not wait");
    writer.execute_batch("COMMIT").unwrap();
    // Blocked in SQLite's busy handler, the thread would be gone until now.
    assert!(longest < std::time::Duration::from_secs(2), "{longest:?}");
    let (responses, td) = delivery.await.unwrap();
    assert!(
        responses.iter().any(|r| r.starts_with("250 2.0.0")),
        "{responses:?}"
    );
    let delivered_dir = td.path().join("mail/example.test/user/Maildir/new");
    assert_eq!(std::fs::read_dir(delivered_dir).unwrap().count(), 1);
}

#[tokio::test]
async fn scanner_size_limit_tempfails_by_default() {
    let (responses, td) = run_session_with_security(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n".to_vec(),
            16 * 1024,
            SecurityConfig {
                rspamd_enabled: true,
                scanner_max_message_bytes: 1,
                ..SecurityConfig::default()
            },
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|r| r.starts_with("451 4.7.1 Message scanner unavailable"))
    );
    let delivered_dir = td.path().join("mail/example.test/user/Maildir/new");
    assert!(!delivered_dir.exists());
}

#[tokio::test]
async fn scanner_size_limit_accept_policy_delivers() {
    let (responses, td) = run_session_with_security(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n".to_vec(),
            16 * 1024,
            SecurityConfig {
                rspamd_enabled: true,
                scanner_max_message_bytes: 1,
                scanner_failure_action: ScannerFailureAction::Accept,
                ..SecurityConfig::default()
            },
        )
        .await;
    assert!(responses.iter().any(|r| r.starts_with("250 ")));
    let delivered_dir = td.path().join("mail/example.test/user/Maildir/new");
    assert_eq!(
        std::fs::read_dir(delivered_dir).expect("maildir").count(),
        1
    );
}

/// Mail the scanner quarantines is filed in the recipient's Junk folder, where
/// mail clients show it, not set aside outside the account.
#[tokio::test]
async fn quarantined_mail_is_delivered_to_the_junk_folder() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = vec![0u8; 4096];
        let _ = stream.read(&mut request).await.expect("read");
        let body = br#"{"action":"add header","score":7.1,"required_score":6.0}"#;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.expect("head");
        stream.write_all(body).await.expect("body");
    });
    let (responses, td) = run_session_with_security(
            b"EHLO localhost\r\nMAIL FROM:<sender@remote.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: spam\r\n\r\nbody\r\n.\r\nQUIT\r\n".to_vec(),
            16 * 1024,
            SecurityConfig {
                rspamd_enabled: true,
                rspamd_url: format!("http://{address}/checkv2"),
                ..SecurityConfig::default()
            },
        )
        .await;
    server.await.expect("server");
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let mail_root = td.path().join("mail");
    let (_, junk) =
        rmail_common::imap_state::load_folder(&mail_root, "example.test", "user", "Junk").unwrap();
    assert_eq!(junk.len(), 1);
    let (_, inbox) =
        rmail_common::imap_state::load_folder(&mail_root, "example.test", "user", "INBOX").unwrap();
    assert!(inbox.is_empty());
    assert!(!mail_root.join("quarantine").exists());
}

#[tokio::test]
async fn clamav_infected_rejects_data_and_does_not_deliver() {
    let td = tempfile::tempdir().expect("tempdir");
    let sock = td.path().join("clamd.sock");
    let listener = UnixListener::bind(&sock).expect("bind");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let body = read_clamav_stream(&mut stream).await;
        assert!(body.starts_with(b"Received:"));
        stream
            .write_all(b"stream: Eicar-Test-Signature FOUND\0")
            .await
            .expect("write");
    });
    let (responses, mail_td) = run_session_with_security(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n".to_vec(),
            16 * 1024,
            SecurityConfig {
                clamav_enabled: true,
                clamav_endpoint: format!("unix:{}", sock.display()),
                ..SecurityConfig::default()
            },
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|r| r.starts_with("554 5.7.1 Message rejected: malware detected"))
    );
    let delivered_dir = mail_td.path().join("mail/example.test/user/Maildir/new");
    assert!(!delivered_dir.exists());
    server.await.expect("server");
}

#[tokio::test]
async fn oversized_data_is_drained_before_next_command() {
    const LIMIT: usize = 1024 * 1024;
    let mut input =
        b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n".to_vec();
    while input.len() < LIMIT + 4096 {
        input.extend(std::iter::repeat_n(b'a', 900));
        input.extend_from_slice(b"\r\n");
    }
    input.extend_from_slice(b".\r\nQUIT\r\n");
    let security = SecurityConfig {
        max_message_bytes: LIMIT,
        ..SecurityConfig::default()
    };
    let (responses, _td) = run_session_with_security(input, LIMIT + 8192, security).await;
    assert!(
        responses
            .iter()
            .any(|r| r == &format!("250-SIZE {LIMIT}\r\n"))
    );
    let oversized = responses
        .iter()
        .filter(|r| r.starts_with("552 5.3.4"))
        .count();
    assert_eq!(oversized, 1);
    assert!(responses.iter().any(|r| r.starts_with("221 2.0.0 Bye")));
}

#[tokio::test]
async fn overlong_data_line_is_drained_before_next_command() {
    let mut input =
        b"EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nMAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n".to_vec();
    input.extend(std::iter::repeat_n(b'a', 1001));
    input.extend_from_slice(b"\r\nQUIT\r\n.\r\nQUIT\r\n");
    let (responses, _td) = run_session_with_policy(
        input,
        16 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Submission,
    )
    .await;
    let line_too_long = responses
        .iter()
        .filter(|r| r.starts_with("500 5.5.2"))
        .count();
    assert_eq!(line_too_long, 1);
    assert!(responses.iter().any(|r| r.starts_with("221 2.0.0 Bye")));
}

#[tokio::test]
async fn bare_lf_data_is_drained_and_rejected_without_command_desynchronization() {
    // Bare LF inside the content fails the message, but only the real
    // <CRLF>.<CRLF> ends it; the lines in between are never commands.
    let input = b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: bad\n\nbody\nNOOP\r\n.\r\nQUIT\r\n"
            .to_vec();
    let (responses, td) = run_session(input, 16 * 1024).await;
    assert_eq!(
        responses
            .iter()
            .filter(|response| response.starts_with("554 5.6.0"))
            .count(),
        1
    );
    // The NOOP inside the drained content was not executed.
    assert!(
        !responses
            .iter()
            .any(|response| response.starts_with("250 2.0.0 OK"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("221 2.0.0 Bye"))
    );
    assert!(
        !td.path()
            .join("mail/example.test/user/Maildir/new")
            .exists()
    );
}

#[tokio::test]
async fn smtp_smuggling_with_non_canonical_end_of_data_is_not_delivered() {
    for terminator in [
        "\r\n.\n",
        "\n.\n",
        "\n.\r\n",
        "\r\n.\r",
        "\r.\r\n",
        "\r\n\r.\r\n",
    ] {
        let input = format!(
            "EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: first\r\n\r\nbody{terminator}MAIL FROM:<ceo@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: smuggled\r\n\r\nsmuggled\r\n.\r\nQUIT\r\n"
        );
        let (responses, td) = run_session(input.into_bytes(), 16 * 1024).await;
        assert_eq!(
            responses
                .iter()
                .filter(|response| response.starts_with("250 2.1.0"))
                .count(),
            1,
            "{terminator:?}: {responses:?}"
        );
        assert!(
            responses
                .iter()
                .any(|response| response.starts_with("554 ")),
            "{terminator:?}: {responses:?}"
        );
        assert_eq!(
            responses
                .iter()
                .filter(|response| response.starts_with("354 "))
                .count(),
            1,
            "{terminator:?}: {responses:?}"
        );
        assert!(
            !td.path()
                .join("mail/example.test/user/Maildir/new")
                .exists(),
            "{terminator:?}: smuggled message delivered"
        );
    }
}

#[tokio::test]
async fn nested_mail_is_rejected_and_a_rejected_mail_leaves_no_transaction() {
    let (responses, td) = run_session(
        b"EHLO localhost\r\nMAIL FROM:<a..b@example.test>\r\nMAIL FROM:<first@example.test>\r\nMAIL FROM:<second@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: x\r\n\r\nbody\r\n.\r\nMAIL FROM:<third@example.test>\r\nRSET\r\nMAIL FROM:<fourth@example.test>\r\nQUIT\r\n"
            .to_vec(),
        16 * 1024,
    )
    .await;
    let replies = responses
        .iter()
        .filter(|response| !response.starts_with("250-") && !response.starts_with("250 ENH"))
        .map(String::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        replies,
        [
            "501 5.5.2 Syntax: MAIL FROM:<address>\r\n",
            "250 2.1.0 Sender OK\r\n",
            "503 5.5.1 Nested MAIL command\r\n",
            "250 2.1.5 Recipient OK\r\n",
            "354 End data with <CR><LF>.<CR><LF>\r\n",
            "250 2.0.0 Message accepted\r\n",
            "250 2.1.0 Sender OK\r\n",
            "250 2.0.0 Reset state\r\n",
            "250 2.1.0 Sender OK\r\n",
            "221 2.0.0 Bye\r\n",
        ]
    );
    assert_eq!(
        std::fs::read_dir(td.path().join("mail/example.test/user/Maildir/new"))
            .unwrap()
            .count(),
        1
    );
}

#[tokio::test]
async fn dsn_parameters_may_extend_mail_and_rcpt_beyond_512_octets() {
    let envid = "e".repeat(100);
    let orcpt = format!("rfc822;{}+40example.test", "o".repeat(60));
    let mail = format!(
        "MAIL FROM:<{}@example.test> SIZE=100 BODY=8BITMIME ENVID={envid} RET=HDRS",
        "s".repeat(60)
    );
    let rcpt = format!("RCPT TO:<user@example.test> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT={orcpt}");
    let padded_rcpt = format!("{rcpt}{}", " ".repeat(600 - rcpt.len()));
    let padded_mail = format!("{mail}{}", " ".repeat(600 - mail.len()));
    let noop = format!("NOOP {}", "x".repeat(600));
    let (responses, _td) = run_session(
        format!("EHLO localhost\r\n{padded_mail}\r\n{padded_rcpt}\r\n{noop}\r\nQUIT\r\n")
            .into_bytes(),
        16 * 1024,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|response| response == "250 2.1.0 Sender OK\r\n"),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|response| response == "250 2.1.5 Recipient OK\r\n"),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|response| response == "500 5.5.2 Line too long\r\n"),
        "{responses:?}"
    );
}

#[tokio::test]
async fn mail_auth_parameter_is_accepted_when_auth_is_supported() {
    let responses = run_encrypted_session(
        b"EHLO localhost\r\nMAIL FROM:<a@example.test> AUTH=<>\r\nRSET\r\nMAIL FROM:<a@example.test> AUTH=someone+2Belse@example.test\r\nRSET\r\nMAIL FROM:<a@example.test> AUTH=<> AUTH=<>\r\nMAIL FROM:<a@example.test> AUTH=bad+ZZ\r\nQUIT\r\n"
            .to_vec(),
        16 * 1024,
    )
    .await;
    assert_eq!(
        responses
            .iter()
            .filter(|response| response.as_str() == "250 2.1.0 Sender OK\r\n")
            .count(),
        2,
        "{responses:?}"
    );
    assert_eq!(
        responses
            .iter()
            .filter(|response| response.starts_with("501 5.5.2"))
            .count(),
        2,
        "{responses:?}"
    );

    // Without TLS the AUTH extension is not offered, so neither is AUTH=.
    let (plaintext, _td) = run_session(
        b"EHLO localhost\r\nMAIL FROM:<a@example.test> AUTH=<>\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert!(
        plaintext
            .iter()
            .any(|response| response.starts_with("555 5.5.4 AUTH parameter")),
        "{plaintext:?}"
    );
}

#[tokio::test]
async fn requiretls_is_only_offered_and_accepted_over_tls() {
    let (plaintext, _td) = run_session(
        b"EHLO localhost\r\nMAIL FROM:<a@example.test> REQUIRETLS\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert!(!plaintext.iter().any(|line| line == "250-REQUIRETLS\r\n"));
    assert!(
        plaintext
            .iter()
            .any(|line| line.starts_with("530 5.7.10 REQUIRETLS")),
        "{plaintext:?}"
    );

    let encrypted = run_encrypted_session(
        b"EHLO localhost\r\nMAIL FROM:<a@example.test> REQUIRETLS\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert!(encrypted.iter().any(|line| line == "250-REQUIRETLS\r\n"));
    assert!(
        encrypted
            .iter()
            .any(|line| line == "250 2.1.0 Sender OK\r\n"),
        "{encrypted:?}"
    );
}

#[tokio::test]
async fn helo_reply_help_and_plaintext_submission_rset() {
    let (responses, _td) = run_session(
        b"HELO client.example\r\nHELP\r\nHELP MAIL\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert_eq!(
        responses[0],
        format!("250 {} Hello client.example\r\n", super::server_hostname())
    );
    assert_eq!(
        responses
            .iter()
            .filter(|line| line.starts_with("214 "))
            .count(),
        2
    );

    let (submission, _td) = run_session_with_policy(
        b"EHLO localhost\r\nRSET\r\nHELP\r\nMAIL FROM:<user@example.test>\r\nQUIT\r\n".to_vec(),
        16 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Submission,
    )
    .await;
    assert!(
        submission
            .iter()
            .any(|line| line == "250 2.0.0 Reset state\r\n")
    );
    assert!(submission.iter().any(|line| line.starts_with("214 ")));
    assert!(
        submission
            .iter()
            .any(|line| line.starts_with("530 5.7.0 Must issue STARTTLS"))
    );
}

#[tokio::test]
async fn strict_commands_and_mail_parameters() {
    let (responses, _td) = run_session(
            b"EHLO localhost\r\nDATA junk\r\nQUITzzz\r\nMAIL FROM:<user@example.test> SIZE=42 BODY=8BITMIME SMTPUTF8\r\nQUIT\r\n".to_vec(),
            16 * 1024,
        )
        .await;
    assert_eq!(
        responses
            .iter()
            .filter(|r| r.starts_with("501 5.5.2"))
            .count(),
        1
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("500 5.5.2 Command unrecognized"))
    );
    assert!(responses.iter().any(|r| r.starts_with("250 ")));
    assert!(responses.iter().any(|r| r.starts_with("221 2.0.0 Bye")));
}

#[tokio::test]
async fn advertised_enhanced_status_codes_are_used_for_command_replies() {
    let (responses, _td) = run_session(
            b"EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<missing@example.test>\r\nRSET\r\nVRFY user@example.test\r\nNOOP\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response == "250 ENHANCEDSTATUSCODES\r\n")
    );
    assert!(
        !responses
            .iter()
            .any(|response| response == "250-REQUIRETLS\r\n")
    );
    for response in responses.iter().filter(|response| {
        !response.starts_with("250-") && response.as_str() != "250 ENHANCEDSTATUSCODES\r\n"
    }) {
        let status = response.split_ascii_whitespace().nth(1).unwrap_or_default();
        let components = status.split('.').collect::<Vec<_>>();
        assert_eq!(components.len(), 3, "{response:?}");
        assert!(
            components.iter().all(|component| !component.is_empty()
                && component.bytes().all(|byte| byte.is_ascii_digit())),
            "{response:?}"
        );
    }
}

#[tokio::test]
async fn bare_lf_command_is_rejected_without_losing_following_crlf_commands() {
    let (responses, _td) = run_session(
        b"EHLO localhost\nEHLO localhost\r\nNOOP\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("500 5.5.2 Command line must end with CRLF"))
    );
    let hello = format!("250-{} Hello localhost\r\n", super::server_hostname());
    assert!(responses.contains(&hello));
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 "))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("221 2.0.0 Bye"))
    );
}

#[tokio::test]
async fn command_preflight_enforces_greeting_transaction_and_auth_order() {
    let (responses, _td) = run_session(
            b"MAIL FROM:<user@example.test>\r\nSTARTTLS\r\nEHLO localhost\r\nMAIL FROM:<user@example.test>\r\nAUTH PLAIN =\r\nRSET\r\nAUTH PLAIN =\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("503 5.5.1 Send HELO/EHLO first"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("503 5.5.1 Send EHLO before STARTTLS"))
    );
    assert!(responses.iter().any(|response| {
        response.starts_with("503 5.5.1 AUTH not permitted during a mail transaction")
    }));
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("538 5.7.11 Encryption required"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("221 2.0.0 Bye"))
    );
}

#[tokio::test]
async fn starttls_rejects_pipelined_plaintext_without_losing_commands() {
    let (td, mail_root, db_path) = setup_mailbox();
    let server_config = tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(
        rmail_common::tls::provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(
        tokio_rustls::rustls::server::ResolvesServerCertUsingSni::new(),
    ));
    let tls_context = Arc::new(super::tls::TlsContext {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
        server_end_point: Vec::new(),
    });
    let (client, server) = duplex(16 * 1024);
    let server_task = tokio::spawn(process_stream(
        Box::new(server),
        mail_root.to_string_lossy().to_string(),
        Some(tls_context),
        Some(db_path.to_string_lossy().to_string()),
        None,
        false,
        false,
        true,
        Arc::new(SecurityConfig::default()),
        SmtpService::Mta,
        None,
    ));
    let mut reader = BufReader::new(client);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.expect("greeting");
    reader
        .get_mut()
        .write_all(b"EHLO localhost\r\nSTARTTLS\r\nNOOP\r\nQUIT\r\n")
        .await
        .expect("commands");
    reader.get_mut().flush().await.expect("flush");
    let ehlo = read_until(&mut reader, "250 ENHANCEDSTATUSCODES").await;
    assert!(ehlo.contains("STARTTLS"));
    let rejection = read_until(&mut reader, "554 5.5.1").await;
    assert!(rejection.contains("did not wait for STARTTLS reply"));
    assert!(
        read_until(&mut reader, "250 2.0.0")
            .await
            .contains("250 2.0.0")
    );
    assert!(
        read_until(&mut reader, "221 2.0.0 Bye")
            .await
            .contains("221 2.0.0 Bye")
    );
    server_task.await.expect("join").expect("server");
    drop(td);
}

#[tokio::test]
async fn starttls_completes_real_handshake_and_requires_fresh_ehlo() {
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::pki_types::ServerName;

    let (_td, mail_root, db_path) = setup_mailbox();
    let (cert_path, key_path) = rmail_common::test_support::localhost_cert();
    let tls_context = super::tls::load_tls_context(cert_path, key_path).expect("TLS context");
    let (client_config, _) = pinned_tls_client_config();

    let (client, server) = duplex(32 * 1024);
    let server_task = tokio::spawn(process_stream(
        Box::new(server),
        mail_root.to_string_lossy().to_string(),
        Some(tls_context),
        Some(db_path.to_string_lossy().to_string()),
        None,
        false,
        false,
        true,
        Arc::new(SecurityConfig::default()),
        SmtpService::Mta,
        None,
    ));
    let mut plaintext = BufReader::new(client);
    let mut greeting = String::new();
    plaintext.read_line(&mut greeting).await.expect("greeting");
    plaintext
        .get_mut()
        .write_all(b"EHLO localhost\r\n")
        .await
        .expect("EHLO");
    plaintext.get_mut().flush().await.expect("flush");
    assert!(
        read_until(&mut plaintext, "250 ENHANCEDSTATUSCODES")
            .await
            .contains("STARTTLS")
    );
    plaintext
        .get_mut()
        .write_all(b"STARTTLS\r\n")
        .await
        .expect("STARTTLS");
    plaintext.get_mut().flush().await.expect("flush");
    let mut ready = String::new();
    plaintext.read_line(&mut ready).await.expect("ready");
    assert_eq!(ready, "220 2.0.0 Ready to start TLS\r\n");

    let connector = TlsConnector::from(Arc::new(client_config));
    let tls_stream = connector
        .connect(
            ServerName::try_from("localhost").expect("server name"),
            plaintext.into_inner(),
        )
        .await
        .expect("TLS handshake");
    let mut encrypted = BufReader::new(tls_stream);
    encrypted
        .get_mut()
        .write_all(b"AUTH PLAIN =\r\nEHLO localhost\r\nQUIT\r\n")
        .await
        .expect("post-TLS commands");
    encrypted.get_mut().flush().await.expect("flush");
    assert!(
        read_until(&mut encrypted, "503 5.5.1")
            .await
            .contains("Send EHLO before AUTH")
    );
    let capabilities = read_until(&mut encrypted, "250 ENHANCEDSTATUSCODES").await;
    assert!(capabilities.contains("AUTH PLAIN LOGIN SCRAM-SHA-256"));
    assert!(!capabilities.contains("STARTTLS"));
    assert!(
        read_until(&mut encrypted, "221 2.0.0 Bye")
            .await
            .contains("221 2.0.0 Bye")
    );
    server_task.await.expect("join").expect("server");
}

#[tokio::test]
async fn auth_plain_and_login_use_shared_bounded_exchange_handler() {
    let plain = run_encrypted_session(
            b"EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\nQUIT\r\n"
                .to_vec(),
            16 * 1024,
        )
        .await;
    assert!(
        plain
            .iter()
            .any(|response| response.starts_with("235 2.7.0"))
    );
    assert!(
        plain
            .iter()
            .any(|response| response.starts_with("503 5.5.0 Already authenticated"))
    );

    let login = run_encrypted_session(
        b"EHLO localhost\r\nAUTH LOGIN\r\ndXNlckBleGFtcGxlLnRlc3Q=\r\ncGFzc3dvcmQ=\r\nQUIT\r\n"
            .to_vec(),
        16 * 1024,
    )
    .await;
    assert!(
        login
            .iter()
            .any(|response| response == "334 VXNlcm5hbWU6\r\n")
    );
    assert!(
        login
            .iter()
            .any(|response| response == "334 UGFzc3dvcmQ6\r\n")
    );
    assert!(
        login
            .iter()
            .any(|response| response.starts_with("235 2.7.0"))
    );
}

#[tokio::test]
async fn auth_scram_sha256_verifies_a_real_client_proof() {
    let (_td, mail_root, db_path) = setup_mailbox();
    let (client, server) = duplex(32 * 1024);
    let server_task = tokio::spawn(process_stream(
        Box::new(server),
        mail_root.to_string_lossy().to_string(),
        None,
        Some(db_path.to_string_lossy().to_string()),
        None,
        true,
        false,
        true,
        Arc::new(SecurityConfig::default()),
        SmtpService::Mta,
        None,
    ));
    let mut reader = BufReader::new(client);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.expect("greeting");
    reader
        .get_mut()
        .write_all(b"EHLO localhost\r\n")
        .await
        .expect("EHLO");
    reader.get_mut().flush().await.expect("flush");
    assert!(
        read_until(&mut reader, "250 ENHANCEDSTATUSCODES")
            .await
            .contains("AUTH")
    );

    let bare = "n=user@example.test,r=clientnonce";
    let first = BASE64_ENGINE.encode(format!("n,,{bare}"));
    reader
        .get_mut()
        .write_all(format!("AUTH SCRAM-SHA-256 {first}\r\n").as_bytes())
        .await
        .expect("AUTH");
    reader.get_mut().flush().await.expect("flush");
    let mut challenge = String::new();
    reader
        .read_line(&mut challenge)
        .await
        .expect("server first");
    assert!(challenge.starts_with("334 "), "{challenge:?}");
    let server_first = String::from_utf8(
        BASE64_ENGINE
            .decode(challenge.trim().strip_prefix("334 ").unwrap())
            .expect("decode server first"),
    )
    .expect("UTF-8 server first");
    let final_message = scram_client_final("password", bare, &server_first);
    reader
        .get_mut()
        .write_all(format!("{}\r\n", BASE64_ENGINE.encode(final_message)).as_bytes())
        .await
        .expect("client final");
    reader.get_mut().flush().await.expect("flush");
    let mut success = String::new();
    reader.read_line(&mut success).await.expect("AUTH success");
    assert!(success.starts_with("235 2.7.0 "));
    let server_final = success
        .trim()
        .strip_prefix("235 2.7.0 ")
        .expect("server final");
    assert!(
        String::from_utf8(BASE64_ENGINE.decode(server_final).unwrap())
            .unwrap()
            .starts_with("v=")
    );
    reader.get_mut().write_all(b"QUIT\r\n").await.expect("QUIT");
    reader.get_mut().flush().await.expect("flush");
    assert!(
        read_until(&mut reader, "221 2.0.0 Bye")
            .await
            .contains("221 2.0.0 Bye")
    );
    server_task.await.expect("join").expect("server");
}

/// Client configuration that trusts exactly the test certificate, and that
/// certificate's DER bytes.
fn pinned_tls_client_config() -> (tokio_rustls::rustls::ClientConfig, Vec<u8>) {
    (
        rmail_common::test_support::tls_client_config(&[]),
        rmail_common::test_support::localhost_cert_der().to_vec(),
    )
}

#[tokio::test]
async fn auth_scram_sha256_plus_binds_to_the_tls_certificate_and_detects_downgrade() {
    use sha2::{Digest, Sha256};
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::pki_types::ServerName;

    let (_td, mail_root, db_path) = setup_mailbox();
    let (cert_path, key_path) = rmail_common::test_support::localhost_cert();
    let tls_context = super::tls::load_tls_context(cert_path, key_path).expect("TLS context");
    let (client_config, certificate) = pinned_tls_client_config();
    let server_end_point = Sha256::digest(&certificate).to_vec();
    assert_eq!(tls_context.server_end_point, server_end_point);

    let (client, server) = duplex(32 * 1024);
    let server_task = tokio::spawn(async move {
        let tls_stream = tls_context
            .acceptor
            .accept(server)
            .await
            .expect("server TLS handshake");
        process_stream(
            Box::new(tls_stream),
            mail_root.to_string_lossy().to_string(),
            Some(tls_context),
            Some(db_path.to_string_lossy().to_string()),
            None,
            true,
            false,
            true,
            Arc::new(SecurityConfig::default()),
            SmtpService::Submission,
            None,
        )
        .await
    });
    let tls_stream = TlsConnector::from(Arc::new(client_config))
        .connect(ServerName::try_from("localhost").unwrap(), client)
        .await
        .expect("client TLS handshake");
    let mut reader = BufReader::new(tls_stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.expect("greeting");

    async fn send<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        reader: &mut BufReader<S>,
        line: &str,
    ) -> String {
        reader
            .get_mut()
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        reader.get_mut().flush().await.unwrap();
        let mut response = String::new();
        reader.read_line(&mut response).await.unwrap();
        response
    }
    fn server_first(challenge: &str) -> String {
        String::from_utf8(
            BASE64_ENGINE
                .decode(challenge.trim().strip_prefix("334 ").expect("challenge"))
                .unwrap(),
        )
        .unwrap()
    }

    reader
        .get_mut()
        .write_all(b"EHLO client.example\r\n")
        .await
        .unwrap();
    let capabilities = read_until(&mut reader, "250 ENHANCEDSTATUSCODES").await;
    assert!(
        capabilities.contains("250-AUTH PLAIN LOGIN SCRAM-SHA-256 SCRAM-SHA-256-PLUS\r\n"),
        "{capabilities}"
    );

    // Downgrade: the client supports binding ("y") but the server offered -PLUS.
    let bare = "n=user@example.test,r=downgrade";
    let first = BASE64_ENGINE.encode(format!("y,,{bare}"));
    let response = send(&mut reader, &format!("AUTH SCRAM-SHA-256 {first}")).await;
    assert!(response.starts_with("535 5.7.8"), "{response:?}");

    // -PLUS with channel-binding data for a different certificate fails.
    let gs2 = "p=tls-server-end-point,,";
    let bare = "n=user@example.test,r=wrongbinding";
    let first = BASE64_ENGINE.encode(format!("{gs2}{bare}"));
    let challenge = send(&mut reader, &format!("AUTH SCRAM-SHA-256-PLUS {first}")).await;
    let wrong = BASE64_ENGINE.encode([gs2.as_bytes(), &[0u8; 32]].concat());
    let final_message =
        scram_client_final_with_binding("password", bare, &server_first(&challenge), &wrong);
    let response = send(&mut reader, &BASE64_ENGINE.encode(final_message)).await;
    assert!(response.starts_with("535 5.7.8"), "{response:?}");

    // A client that does not send channel binding cannot use -PLUS.
    let first = BASE64_ENGINE.encode("n,,n=user@example.test,r=nobinding");
    let response = send(&mut reader, &format!("AUTH SCRAM-SHA-256-PLUS {first}")).await;
    assert!(response.starts_with("501 5.5.2"), "{response:?}");

    // Correct tls-server-end-point binding authenticates.
    let bare = "n=user@example.test,r=plusnonce";
    let first = BASE64_ENGINE.encode(format!("{gs2}{bare}"));
    let challenge = send(&mut reader, &format!("AUTH SCRAM-SHA-256-PLUS {first}")).await;
    let binding = BASE64_ENGINE.encode([gs2.as_bytes(), &server_end_point].concat());
    let final_message =
        scram_client_final_with_binding("password", bare, &server_first(&challenge), &binding);
    let response = send(&mut reader, &BASE64_ENGINE.encode(final_message)).await;
    assert!(response.starts_with("235 2.7.0 "), "{response:?}");

    let response = send(&mut reader, "QUIT").await;
    assert!(response.starts_with("221 "), "{response:?}");
    server_task.await.expect("join").expect("server");
}

#[tokio::test]
async fn auth_scram_sha256_plus_accepts_tls_exporter_binding_on_tls13() {
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::{ProtocolVersion, pki_types::ServerName};

    let (_td, mail_root, db_path) = setup_mailbox();
    let (cert_path, key_path) = rmail_common::test_support::localhost_cert();
    let tls_context = super::tls::load_tls_context(cert_path, key_path).expect("TLS context");
    let (client_config, _) = pinned_tls_client_config();

    let (client, server) = duplex(32 * 1024);
    let server_task = tokio::spawn(async move {
        let tls_stream = tls_context
            .acceptor
            .accept(server)
            .await
            .expect("server TLS handshake");
        let bindings = tls_context.channel_bindings(tls_stream.get_ref().1);
        assert!(bindings.tls_exporter.is_some(), "TLS 1.3 exporter binding");
        super::session::process_stream_with_bindings(
            Box::new(tls_stream),
            mail_root.to_string_lossy().to_string(),
            Some(tls_context),
            Some(db_path.to_string_lossy().to_string()),
            None,
            true,
            false,
            true,
            Arc::new(SecurityConfig::default()),
            SmtpService::Submission,
            None,
            Some(bindings),
            None,
            None,
        )
        .await
    });
    let tls_stream = TlsConnector::from(Arc::new(client_config))
        .connect(ServerName::try_from("localhost").unwrap(), client)
        .await
        .expect("client TLS handshake");
    assert_eq!(
        tls_stream.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    // The binding covers the hybrid key exchange like any other.
    assert!(rmail_common::tls::is_hybrid(
        tls_stream.get_ref().1.negotiated_key_exchange_group()
    ));
    let mut exporter = [0u8; 32];
    tls_stream
        .get_ref()
        .1
        .export_keying_material(&mut exporter, b"EXPORTER-Channel-Binding", Some(&[]))
        .expect("exporter");
    let mut reader = BufReader::new(tls_stream);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.expect("greeting");
    reader
        .get_mut()
        .write_all(b"EHLO client.example\r\n")
        .await
        .unwrap();
    let capabilities = read_until(&mut reader, "250 ENHANCEDSTATUSCODES").await;
    assert!(
        capabilities.contains("SCRAM-SHA-256-PLUS"),
        "{capabilities}"
    );

    let gs2 = "p=tls-exporter,,";
    let bare = "n=user@example.test,r=exporternonce";
    let first = BASE64_ENGINE.encode(format!("{gs2}{bare}"));
    reader
        .get_mut()
        .write_all(format!("AUTH SCRAM-SHA-256-PLUS {first}\r\n").as_bytes())
        .await
        .unwrap();
    let mut challenge = String::new();
    reader.read_line(&mut challenge).await.unwrap();
    let server_first = String::from_utf8(
        BASE64_ENGINE
            .decode(challenge.trim().strip_prefix("334 ").expect("challenge"))
            .unwrap(),
    )
    .unwrap();
    let binding = BASE64_ENGINE.encode([gs2.as_bytes(), &exporter].concat());
    let final_message = scram_client_final_with_binding("password", bare, &server_first, &binding);
    reader
        .get_mut()
        .write_all(format!("{}\r\n", BASE64_ENGINE.encode(final_message)).as_bytes())
        .await
        .unwrap();
    let mut response = String::new();
    reader.read_line(&mut response).await.unwrap();
    assert!(response.starts_with("235 2.7.0 "), "{response:?}");
    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    assert!(read_until(&mut reader, "221 ").await.contains("221 "));
    server_task.await.expect("join").expect("server");
}

#[tokio::test]
async fn scram_unknown_user_gets_a_stable_fake_challenge_and_fails_at_client_final() {
    fn server_first(responses: &[String], nth: usize) -> String {
        let challenge = responses
            .iter()
            .filter(|line| line.starts_with("334 "))
            .nth(nth)
            .expect("SCRAM challenge");
        String::from_utf8(
            BASE64_ENGINE
                .decode(challenge.trim().strip_prefix("334 ").unwrap())
                .unwrap(),
        )
        .unwrap()
    }
    let first = BASE64_ENGINE.encode("n,,n=nobody@example.test,r=fakenonce");
    let final_message = BASE64_ENGINE.encode("c=biws,r=fakenonce,p=AAAA");
    let input = format!(
        "EHLO localhost\r\nAUTH SCRAM-SHA-256 {first}\r\n*\r\nAUTH SCRAM-SHA-256 {first}\r\n{final_message}\r\nQUIT\r\n"
    );
    let responses = run_encrypted_session(input.into_bytes(), 16 * 1024).await;
    let first_challenge = server_first(&responses, 0);
    let second_challenge = server_first(&responses, 1);
    assert!(first_challenge.contains(",s="), "{first_challenge}");
    let salt = |message: &str| {
        message
            .split(',')
            .find(|part| part.starts_with("s="))
            .unwrap()
            .to_string()
    };
    assert_eq!(salt(&first_challenge), salt(&second_challenge));
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("535 5.7.8 Authentication credentials invalid")),
        "{responses:?}"
    );
}

#[tokio::test]
async fn scram_plus_is_not_offered_without_tls_binding_data() {
    let responses = run_encrypted_session(
        b"EHLO localhost\r\nAUTH SCRAM-SHA-256-PLUS cD10bHMtc2VydmVyLWVuZC1wb2ludCwsbj11LHI9eA==\r\nAUTH SCRAM-SHA-256 eSwsbj11c2VyQGV4YW1wbGUudGVzdCxyPWFiYw==\r\n*\r\nQUIT\r\n"
            .to_vec(),
        16 * 1024,
    )
    .await;
    let auth = responses
        .iter()
        .find(|line| line.starts_with("250-AUTH "))
        .expect("AUTH capability");
    assert!(!auth.contains("SCRAM-SHA-256-PLUS"), "{auth:?}");
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("504 5.5.4 SCRAM-SHA-256-PLUS requires TLS")),
        "{responses:?}"
    );
    // Without -PLUS on offer, gs2 flag "y" is legitimate.
    assert!(
        responses.iter().any(|line| line.starts_with("334 ")),
        "{responses:?}"
    );
}

#[tokio::test]
async fn auth_cancellation_and_invalid_parameters_preserve_command_stream() {
    let responses = run_encrypted_session(
        b"EHLO localhost\r\nAUTH LOGIN extra extra\r\nAUTH LOGIN\r\n*\r\nNOOP\r\nQUIT\r\n".to_vec(),
        16 * 1024,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("501 5.5.4 Invalid AUTH parameters"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("501 5.7.0 Authentication canceled"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 "))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("221 "))
    );
}

#[tokio::test]
async fn overlong_auth_continuation_is_drained_before_next_command() {
    let mut input = b"EHLO localhost\r\nAUTH LOGIN\r\n".to_vec();
    input.extend(std::iter::repeat_n(b'A', protocol::MAX_AUTH_LINE_BYTES + 1));
    input.extend_from_slice(b"\r\nNOOP\r\nQUIT\r\n");
    let responses = run_encrypted_session(input, 32 * 1024).await;
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("500 5.5.2 AUTH response line too long"))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("250 "))
    );
    assert!(
        responses
            .iter()
            .any(|response| response.starts_with("221 "))
    );
}

#[tokio::test]
async fn declared_mail_size_over_limit_is_rejected_before_data() {
    let input = format!(
        "EHLO localhost\r\nMAIL FROM:<user@example.test> SIZE={}\r\nQUIT\r\n",
        SecurityConfig::default().max_message_bytes + 1
    );
    let (responses, _td) = run_session(input.into_bytes(), 16 * 1024).await;
    assert!(responses.iter().any(|r| r.starts_with("552 5.3.4")));
    assert!(responses.iter().any(|r| r.starts_with("221 2.0.0 Bye")));
}

/// One session from `peer` to the given service, plaintext, against the
/// standard test mailboxes; returns the replies and the mail root.
async fn run_session_from(
    input: Vec<u8>,
    service: SmtpService,
    peer: &str,
    prepare: impl FnOnce(&std::path::Path) -> Vec<u8>,
) -> (Vec<String>, tempfile::TempDir) {
    let (td, mail_root, db_path) = setup_mailbox();
    let mut input = input;
    let prefix = prepare(&mail_root);
    input.splice(0..0, prefix);
    let (client, server) = duplex(65536);
    let peer: std::net::SocketAddr = peer.parse().unwrap();
    let server_task = tokio::spawn(async move {
        process_stream(
            Box::new(server),
            mail_root.to_string_lossy().to_string(),
            None,
            Some(db_path.to_string_lossy().to_string()),
            Some(peer),
            false,
            false,
            true,
            Arc::new(SecurityConfig::default()),
            service,
            None,
        )
        .await
    });
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("greeting");
    reader.get_mut().write_all(&input).await.expect("write");
    reader.get_mut().flush().await.expect("flush");
    let mut responses = Vec::new();
    loop {
        let mut resp = String::new();
        reader.read_line(&mut resp).await.expect("read response");
        if resp.is_empty() {
            break;
        }
        let bye = resp.starts_with("221 2.0.0 Bye");
        responses.push(resp);
        if bye {
            break;
        }
    }
    drop(reader);
    server_task.await.expect("join").expect("server");
    (responses, td)
}

fn webmail_auth(mail_root: &std::path::Path, user: &str, wrong: bool) -> Vec<u8> {
    let key = rmail_common::runtime::webmail_submission_key(mail_root).unwrap();
    let secret = if wrong { "0".repeat(key.len()) } else { key };
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}\0{secret}"));
    format!("EHLO localhost\r\nAUTH X-RMAIL-WEBMAIL {token}\r\n").into_bytes()
}

/// So that webmail can tell the user to try again, unlike after a wrong
/// secret.
#[tokio::test]
async fn webmail_hears_that_the_accounts_are_busy() {
    let held = std::cell::RefCell::new(None);
    let (busy, _td) = run_session_from(
        b"MAIL FROM:<user@example.test>\r\nQUIT\r\n".to_vec(),
        SmtpService::Submission,
        "127.0.0.1:40000",
        |root| {
            // Readers wait only while there is no log, which needs a file
            // that nothing else has open.
            let path = root.parent().unwrap().join("config.db");
            let copy = path.with_extension("copy");
            let open = || rmail_common::sqlite_pool::connection(&path).unwrap();
            open()
                .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
                .unwrap();
            for log in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{log}", path.display()));
            }
            std::fs::rename(copy, &path).unwrap();
            let lock = open();
            lock.execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE")
                .unwrap();
            held.replace(Some(lock));
            webmail_auth(root, "user@example.test", false)
        },
    )
    .await;
    let reply = rmail_common::local_submit::BUSY_ACCOUNTS;
    assert!(busy.iter().any(|l| l.starts_with(reply)), "{busy:?}");
    assert!(busy.iter().any(|l| l.starts_with("530 ")), "{busy:?}");
}

/// Webmail and the scheduled mail of every account come from one address, so
/// one deleted account must not lock the others out.
#[tokio::test]
async fn webmail_is_not_held_to_the_login_throttle() {
    // An address no other test uses: the throttle is shared.
    let peer = "127.0.0.77:40000";
    let ip = "127.0.0.77".parse().unwrap();
    let auth = |user: &'static str, wrong| {
        run_session_from(
            b"QUIT\r\n".to_vec(),
            SmtpService::Submission,
            peer,
            move |root| webmail_auth(root, user, wrong),
        )
    };
    for _ in 0..12 {
        let (gone, _) = auth("gone@example.test", false).await;
        assert!(gone.iter().any(|l| l.starts_with("550 5.1.1")), "{gone:?}");
    }
    assert!(crate::limits::auth_block_remaining(ip).is_none());

    // Wrong secrets count, and are all that is locked out.
    for _ in 0..5 {
        auth("user@example.test", true).await;
    }
    assert!(crate::limits::auth_block_remaining(ip).is_some());
    let (wrong, _) = auth("user@example.test", true).await;
    assert!(
        wrong.iter().any(|l| l.starts_with("454 4.7.1")),
        "{wrong:?}"
    );
    let (right, _) = auth("user@example.test", false).await;
    assert!(
        right.iter().any(|l| l.starts_with("235 2.7.0")),
        "{right:?}"
    );
}

#[tokio::test]
async fn local_webmail_submits_as_its_user_over_loopback_only() {
    let message = b"MAIL FROM:<user@example.test>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\nFrom: user@example.test\r\nTo: postmaster@example.test\r\nSubject: hi\r\n\r\nhello\r\n.\r\nQUIT\r\n".to_vec();
    let (sent, td) = run_session_from(
        message.clone(),
        SmtpService::Submission,
        "127.0.0.1:40000",
        |root| webmail_auth(root, "user@example.test", false),
    )
    .await;
    assert!(sent.iter().any(|l| l.starts_with("235 2.7.0")), "{sent:?}");
    assert!(
        !sent.iter().any(|l| l.contains("X-RMAIL-WEBMAIL")),
        "never advertised: {sent:?}"
    );
    assert!(sent.iter().any(|l| l.starts_with("354")), "{sent:?}");
    let last = sent.iter().rev().find(|l| l.starts_with("250")).unwrap();
    assert!(last.contains("2.0.0"), "message accepted: {sent:?}");
    let key = rmail_common::runtime::webmail_submission_key_path(&td.path().join("mail"));
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&key).unwrap().permissions())
            & 0o777,
        0o600
    );

    // The session is the user's: sending as someone else is still refused.
    let (spoof, _) = run_session_from(
        b"MAIL FROM:<postmaster@example.test>\r\nQUIT\r\n".to_vec(),
        SmtpService::Submission,
        "[::1]:40000",
        |root| webmail_auth(root, "user@example.test", false),
    )
    .await;
    assert!(
        spoof.iter().any(|l| l.starts_with("553 5.7.1")),
        "{spoof:?}"
    );

    let (wrong, _) = run_session_from(
        b"QUIT\r\n".to_vec(),
        SmtpService::Submission,
        "127.0.0.1:40000",
        |root| webmail_auth(root, "user@example.test", true),
    )
    .await;
    assert!(
        // Temporary: it says nothing about the account.
        wrong.iter().any(|l| l.starts_with("454 4.7.0")),
        "{wrong:?}"
    );

    let (remote, _) = run_session_from(
        message.clone(),
        SmtpService::Submission,
        "192.0.2.10:40000",
        |root| webmail_auth(root, "user@example.test", false),
    )
    .await;
    assert!(!remote.iter().any(|l| l.starts_with("235")), "{remote:?}");
    assert!(
        remote
            .iter()
            .any(|l| l.starts_with("530 5.7.0 Must issue STARTTLS")),
        "{remote:?}"
    );

    let (mta, _) = run_session_from(
        b"QUIT\r\n".to_vec(),
        SmtpService::Mta,
        "127.0.0.1:40000",
        |root| webmail_auth(root, "user@example.test", false),
    )
    .await;
    assert!(!mta.iter().any(|l| l.starts_with("235")), "{mta:?}");
}

/// What else runs on this host cannot use up the connections webmail and
/// scheduled mail need, and gains nothing itself.
#[tokio::test]
async fn webmail_gets_through_when_loopback_is_over_its_connection_rate() {
    use crate::listener::{ListenerContext, run_listener};
    const LIMITED: &str = "421 4.7.0 Connection rate limit exceeded\r\n";

    let (_td, mail_root, db_path) = setup_mailbox();
    let context = ListenerContext {
        mail_root: mail_root.to_string_lossy().to_string(),
        tls: tokio::sync::watch::channel(None).1,
        db_path: Some(db_path.to_string_lossy().to_string()),
        enforce_dmarc: false,
        security: Arc::new(SecurityConfig {
            smtp_max_connections_per_minute: 2,
            ..Default::default()
        }),
        session_limit: Arc::new(tokio::sync::Semaphore::new(100)),
        service: SmtpService::Mta,
        implicit_tls: false,
        shutdown: rmail_common::runtime::GracefulShutdown::new(),
    };
    let mut addresses = Vec::new();
    for service in [SmtpService::Submission, SmtpService::Mta] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addresses.push(listener.local_addr().unwrap());
        let context = context.serving(service, false);
        tokio::spawn(run_listener("test".to_string(), listener, context));
    }
    // Everything the server says to `input`. The client addresses are ones no
    // other test uses: the count is shared.
    let session = |from: &'static str, server: std::net::SocketAddr, input: Vec<u8>| async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        let mut stream = BufReader::new(socket.connect(server).await.unwrap());
        let mut said = String::new();
        stream.read_line(&mut said).await.unwrap();
        if said.starts_with("220") {
            stream.get_mut().write_all(&input).await.unwrap();
        }
        // A close with input left unread may end in a reset.
        while stream.read_line(&mut said).await.is_ok_and(|read| read > 0) {}
        said
    };
    let [submission, mta] = addresses[..] else {
        unreachable!()
    };
    let webmail = |wrong| {
        let mut input = webmail_auth(&mail_root, "user@example.test", wrong);
        input.extend_from_slice(b"MAIL FROM:<user@example.test>\r\nQUIT\r\n");
        input
    };
    let quit = || b"QUIT\r\n".to_vec();

    // Its own connections are not counted, those of others are.
    for _ in 0..5 {
        let said = session("127.0.0.78", submission, webmail(false)).await;
        assert!(said.contains("\r\n250 2.1.0"), "{said}");
    }
    for _ in 0..2 {
        let said = session("127.0.0.78", mta, quit()).await;
        assert!(said.contains("\r\n221 "), "{said}");
    }
    assert_eq!(session("127.0.0.78", mta, quit()).await, LIMITED);
    assert_eq!(session("127.0.0.78", mta, webmail(false)).await, LIMITED);

    // Beyond the limit it gets through, and nothing else does.
    let said = session("127.0.0.78", submission, webmail(false)).await;
    assert!(said.contains("\r\n250 2.1.0"), "{said}");
    // Also next to connections that say nothing, which are soon closed.
    let mut idle = tokio::task::JoinSet::new();
    let (opened, mut all_opened) = tokio::sync::mpsc::channel::<()>(1);
    for _ in 0..40 {
        let opened = opened.clone();
        idle.spawn(async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.78:0".parse().unwrap()).unwrap();
            let mut stream = BufReader::new(socket.connect(submission).await.unwrap());
            let mut said = String::new();
            stream.read_line(&mut said).await.unwrap();
            drop(opened);
            while stream.read_line(&mut said).await.unwrap() > 0 {}
            said
        });
    }
    drop(opened);
    assert!(all_opened.recv().await.is_none());
    let said = session("127.0.0.78", submission, webmail(false)).await;
    assert!(said.contains("\r\n250 2.1.0"), "{said}");
    let closed = tokio::time::timeout(std::time::Duration::from_secs(8), idle.join_all()).await;
    for said in closed.expect("closed soon") {
        assert!(
            said.starts_with("220 ") && said.ends_with("421 4.4.2 Timeout\r\n"),
            "{said}"
        );
    }

    let said = session("127.0.0.78", submission, webmail(true)).await;
    assert!(said.contains("\r\n454 4.7.0 "), "{said}");
    assert!(!said.contains("\r\n530 ") && !said.contains("\r\n221 "));
    for input in [
        "MAIL FROM:<user@example.test>\r\n",
        "AUTH PLAIN AHVzZXIAcHc=\r\n",
        "STARTTLS\r\n",
        "NOOP\r\n",
    ] {
        let said = session(
            "127.0.0.78",
            submission,
            format!("EHLO x\r\n{input}").into_bytes(),
        )
        .await;
        assert!(said.ends_with(LIMITED), "{input}: {said}");
    }
}

fn files_in(path: std::path::PathBuf) -> usize {
    std::fs::read_dir(path).map_or(0, |entries| entries.count())
}

fn queued_eml(td: &tempfile::TempDir) -> Vec<String> {
    let queue = td.path().join("mail/outbound/maildrop/queue");
    std::fs::read_dir(queue)
        .map(|entries| {
            entries
                .filter_map(|entry| {
                    let path = entry.ok()?.path();
                    (path.extension().and_then(|e| e.to_str()) == Some("eml"))
                        .then(|| std::fs::read_to_string(path).unwrap_or_default())
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn deliver_with_script(
    script: &str,
    messages: &[(&str, &str)],
) -> (Vec<String>, tempfile::TempDir) {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::put_sieve_script(&db_path, "user@example.test", "main", script).unwrap();
    rmail_common::db::set_active_sieve_script(&db_path, "user@example.test", Some("main")).unwrap();
    let mut input = String::from("EHLO localhost\r\n");
    for (from, headers_and_body) in messages {
        input.push_str(&format!(
            "MAIL FROM:<{from}>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n{headers_and_body}\r\n.\r\n"
        ));
    }
    input.push_str("QUIT\r\n");
    run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await
}

fn inbox(td: &tempfile::TempDir) -> usize {
    files_in(td.path().join("mail/example.test/user/Maildir/new"))
}

fn accepted(responses: &[String]) -> usize {
    responses
        .iter()
        .filter(|r| r.starts_with("250 2.0.0 Message accepted"))
        .count()
}

#[tokio::test]
async fn sieve_fileinto_routes_matching_mail_and_keeps_the_rest() {
    let script =
        "require \"fileinto\"; if header :contains \"subject\" \"invoice\" { fileinto \"Bills\"; }";
    let (responses, td) = deliver_with_script(
        script,
        &[
            ("a@remote.test", "Subject: Invoice 42\r\n\r\npay"),
            ("b@remote.test", "Subject: hello\r\n\r\nhi"),
        ],
    )
    .await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(
        files_in(td.path().join("mail/example.test/user/Maildir/.Bills/new")),
        1
    );
    assert_eq!(inbox(&td), 1);
}

#[tokio::test]
async fn sieve_discard_accepts_but_stores_nothing() {
    let (responses, td) =
        deliver_with_script("discard;", &[("a@remote.test", "Subject: x\r\n\r\nb")]).await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(inbox(&td), 0);
}

#[tokio::test]
async fn sieve_invalid_script_falls_back_to_inbox() {
    let (responses, td) = deliver_with_script(
        "this is not sieve",
        &[("a@remote.test", "Subject: x\r\n\r\nb")],
    )
    .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(inbox(&td), 1);
}

#[tokio::test]
async fn sieve_redirect_queues_forwarded_copy_and_skips_inbox() {
    let (responses, td) = deliver_with_script(
        "redirect \"elsewhere@forward.test\";",
        &[("a@remote.test", "Subject: x\r\n\r\nb")],
    )
    .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(inbox(&td), 0);
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1, "{queued:?}");
    assert!(queued[0].contains("X-RMail-Envelope-To: elsewhere@forward.test\r\n"));
    assert!(queued[0].contains("X-RMail-Envelope-From: a@remote.test\r\n"));
}

#[tokio::test]
async fn sieve_redirect_to_own_address_keeps_the_message() {
    for script in [
        "redirect \"User@example.test\";",
        "keep; redirect \"user@example.test\";",
        "require \"fileinto\"; fileinto \"inbox\"; redirect \"user@example.test\";",
    ] {
        let (responses, td) =
            deliver_with_script(script, &[("a@remote.test", "Subject: x\r\n\r\nb")]).await;
        assert_eq!(accepted(&responses), 1, "{script}: {responses:?}");
        assert_eq!(inbox(&td), 1, "{script}");
        assert!(queued_eml(&td).is_empty(), "{script}");
    }
}

#[tokio::test]
async fn sieve_redirect_over_lmtp_reports_delivered() {
    let (td, mail_root, db_path) = setup_mailbox();
    let account = "user@example.test";
    rmail_common::db::put_sieve_script(&db_path, account, "main", "redirect \"x@forward.test\";")
        .unwrap();
    rmail_common::db::set_active_sieve_script(&db_path, account, Some("main")).unwrap();
    let (responses, td) = run_prepared_session(
        b"LHLO localhost\r\nMAIL FROM:<a@remote.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nSubject: x\r\n\r\nb\r\n.\r\nQUIT\r\n"
            .to_vec(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Lmtp,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line == "250 2.1.5 Delivered <user@example.test>\r\n"),
        "{responses:?}"
    );
    assert_eq!(queued_eml(&td).len(), 1);
}

#[tokio::test]
async fn sieve_script_runs_for_unicode_domain_recipients() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_mailbox(&db_path, "bob@bücher.example", None, None, None).unwrap();
    // ManageSieve stores scripts under the canonical (ASCII) address.
    let account = "bob@xn--bcher-kva.example";
    rmail_common::db::put_sieve_script(&db_path, account, "main", "redirect \"x@forward.test\";")
        .unwrap();
    rmail_common::db::set_active_sieve_script(&db_path, account, Some("main")).unwrap();
    let (responses, td) = run_prepared_session(
        "EHLO localhost\r\nMAIL FROM:<a@remote.test> SMTPUTF8\r\nRCPT TO:<bob@BÜCHER.example>\r\nDATA\r\nSubject: x\r\n\r\nb\r\n.\r\nQUIT\r\n"
            .as_bytes()
            .to_vec(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1, "{responses:?}");
    assert!(queued[0].contains("X-RMail-Envelope-To: x@forward.test\r\n"));
}

#[tokio::test]
async fn sieve_vacation_replies_once_per_sender_and_keeps_the_message() {
    let script = "require \"vacation\"; vacation :subject \"Away\" \"Back Monday\";";
    let message = "From: a@remote.test\r\nTo: user@example.test\r\nSubject: ping\r\n\r\nb";
    let (responses, td) = deliver_with_script(
        script,
        &[("a@remote.test", message), ("a@remote.test", message)],
    )
    .await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(inbox(&td), 2);
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1, "one reply per sender: {queued:?}");
    assert!(queued[0].starts_with("X-RMail-Envelope-To: a@remote.test\r\n"));
    assert!(queued[0].contains("Subject: Away\r\n"));
    assert!(queued[0].contains("Auto-Submitted: auto-replied\r\n"));
}

#[tokio::test]
async fn sieve_vacation_skips_bulk_mail_and_null_senders() {
    let script = "require \"vacation\"; vacation \"away\";";
    let (_, td) = deliver_with_script(
        script,
        &[
            (
                "a@remote.test",
                "From: a@remote.test\r\nTo: user@example.test\r\nPrecedence: bulk\r\n\r\nb",
            ),
            ("", "To: user@example.test\r\nSubject: bounce\r\n\r\nb"),
        ],
    )
    .await;
    assert_eq!(inbox(&td), 2);
    assert!(queued_eml(&td).is_empty());
}

async fn deliver_plain(
    setup: impl FnOnce(&std::path::Path),
    messages: &[(&str, &str)],
) -> (Vec<String>, tempfile::TempDir) {
    let (td, mail_root, db_path) = setup_mailbox();
    setup(&db_path);
    let mut input = String::from("EHLO localhost\r\n");
    for (from, headers_and_body) in messages {
        input.push_str(&format!(
            "MAIL FROM:<{from}>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n{headers_and_body}\r\n.\r\n"
        ));
    }
    input.push_str("QUIT\r\n");
    run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await
}

#[tokio::test]
async fn jmap_vacation_response_replies_without_a_sieve_script() {
    let message = "From: a@remote.test\r\nTo: user@example.test\r\nSubject: ping\r\n\r\nb";
    let (responses, td) = deliver_plain(
        |db| {
            rmail_common::db::set_vacation_response(
                db,
                "user@example.test",
                &rmail_common::db::VacationResponse {
                    enabled: true,
                    subject: Some("Out of office".to_string()),
                    text_body: Some("Back on Monday.".to_string()),
                    html_body: Some("<p>Back on Monday.</p>".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        },
        &[("a@remote.test", message), ("a@remote.test", message)],
    )
    .await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(inbox(&td), 2);
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1, "one reply per sender: {queued:?}");
    assert!(queued[0].contains("Subject: Out of office\r\n"));
    assert!(queued[0].contains("multipart/alternative"));
    assert!(queued[0].contains("<p>Back on Monday.</p>"));
}

#[tokio::test]
async fn jmap_vacation_response_is_quiet_for_mail_the_script_discards() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::put_sieve_script(&db_path, "user@example.test", "main", "discard;").unwrap();
    rmail_common::db::set_active_sieve_script(&db_path, "user@example.test", Some("main")).unwrap();
    rmail_common::db::set_vacation_response(
        &db_path,
        "user@example.test",
        &rmail_common::db::VacationResponse {
            enabled: true,
            text_body: Some("Away".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let (responses, td) = run_prepared_session(
        b"EHLO localhost\r\nMAIL FROM:<a@remote.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nFrom: a@remote.test\r\nTo: user@example.test\r\n\r\nb\r\n.\r\nQUIT\r\n".to_vec(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert!(queued_eml(&td).is_empty(), "no reply for discarded mail");
}

#[tokio::test]
async fn jmap_vacation_response_respects_its_dates_and_sieve_filing() {
    let future = chrono::Utc::now().timestamp() + 86_400;
    let (_, td) = deliver_plain(
        |db| {
            rmail_common::db::set_vacation_response(
                db,
                "user@example.test",
                &rmail_common::db::VacationResponse {
                    enabled: true,
                    from_date: Some(future),
                    text_body: Some("Away".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        },
        &[(
            "a@remote.test",
            "From: a@remote.test\r\nTo: user@example.test\r\nSubject: x\r\n\r\nb",
        )],
    )
    .await;
    assert!(queued_eml(&td).is_empty(), "not before fromDate");

    // With a filing script the reply still goes out and the filing holds.
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::put_sieve_script(
        &db_path,
        "user@example.test",
        "main",
        "require \"fileinto\"; fileinto \"Archive\";",
    )
    .unwrap();
    rmail_common::db::set_active_sieve_script(&db_path, "user@example.test", Some("main")).unwrap();
    rmail_common::db::set_vacation_response(
        &db_path,
        "user@example.test",
        &rmail_common::db::VacationResponse {
            enabled: true,
            text_body: Some("Away".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let (_, td) = run_prepared_session(
        b"EHLO localhost\r\nMAIL FROM:<a@remote.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nFrom: a@remote.test\r\nTo: user@example.test\r\n\r\nb\r\n.\r\nQUIT\r\n".to_vec(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path.clone(),
    )
    .await;
    assert_eq!(inbox(&td), 0);
    assert_eq!(queued_eml(&td).len(), 1);
    assert_eq!(
        rmail_common::db::get_active_sieve_script(&db_path, "user@example.test")
            .unwrap()
            .as_deref(),
        Some("require \"fileinto\"; fileinto \"Archive\";")
    );
}

/// An iMIP message (RFC 6047) from `from` with an iTIP calendar part.
fn imip_mail(from: &str, method: &str, organizer: &str, attendee: &str, partstat: &str) -> String {
    format!(
        "From: {from}\r\nTo: user@example.test\r\nSubject: Review\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nInvitation\r\n\
         --b\r\nContent-Type: text/calendar; method={method}; charset=utf-8\r\n\r\n\
         BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//remote//EN\r\nMETHOD:{method}\r\n\
         BEGIN:VEVENT\r\nUID:imip-1\r\nDTSTAMP:20261001T000000Z\r\nDTSTART:20261012T090000Z\r\n\
         DURATION:PT1H\r\nSUMMARY:Review\r\nORGANIZER:mailto:{organizer}\r\n\
         ATTENDEE;PARTSTAT={partstat}:mailto:{attendee}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n\
         --b--"
    )
}

fn user_dav(mail_root: &Path) -> rmail_common::sqlite_pool::SqliteConnection {
    rmail_common::jmap::store::open(mail_root, "example.test", "user").unwrap()
}

fn schedule_inbox(mail_root: &Path) -> Vec<String> {
    use rmail_common::dav::store;
    let conn = user_dav(mail_root);
    store::objects(&conn, &store::inbox(&conn).unwrap())
        .unwrap()
        .into_iter()
        .map(|object| object.data)
        .collect()
}

/// The user organizes `imip-1` with `attendee` invited.
fn organize_event(mail_root: &Path, attendee: &str) {
    use rmail_common::dav::store;
    let conn = user_dav(mail_root);
    let event = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:imip-1\r\n\
         DTSTAMP:20261001T000000Z\r\nDTSTART:20261012T090000Z\r\nDURATION:PT1H\r\n\
         SUMMARY:Review\r\nORGANIZER:mailto:user@example.test\r\n\
         ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:{attendee}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let calendar = store::default_calendar(&conn).unwrap();
    store::put(&conn, &calendar, "imip.ics", &event, &|_| true)
        .unwrap()
        .unwrap();
}

fn organized_event(mail_root: &Path) -> String {
    use rmail_common::dav::store;
    let conn = user_dav(mail_root);
    let data = store::find_by_uid(&conn, "imip-1").unwrap().unwrap().1.data;
    // Unfolded, to match whole lines.
    data.replace("\r\n ", "")
}

#[tokio::test]
async fn imip_invitations_reach_the_schedule_inbox_without_touching_calendars() {
    let invite = imip_mail(
        "boss@remote.test",
        "REQUEST",
        "boss@remote.test",
        "user@example.test",
        "NEEDS-ACTION",
    );
    let (responses, td) = deliver_plain(|_| {}, &[("boss@remote.test", &invite)]).await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    assert_eq!(inbox(&td), 1, "the mail itself is delivered");
    let mail_root = td.path().join("mail");
    let kept = schedule_inbox(&mail_root);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].contains("METHOD:REQUEST") && kept[0].contains("UID:imip-1"));
    let conn = user_dav(&mail_root);
    assert!(
        rmail_common::dav::store::find_by_uid(&conn, "imip-1")
            .unwrap()
            .is_none(),
        "never added to a calendar"
    );
}

#[tokio::test]
async fn imip_problems_never_fail_delivery() {
    let broken = "From: a@remote.test\r\nTo: user@example.test\r\nMIME-Version: 1.0\r\n\
                  Content-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\nBEGIN:VEVENT";
    // Addressed to someone else; and a method that is not scheduling.
    let elsewhere = imip_mail(
        "a@remote.test",
        "REQUEST",
        "a@remote.test",
        "carol@remote.test",
        "NEEDS-ACTION",
    );
    let publish = imip_mail(
        "a@remote.test",
        "PUBLISH",
        "a@remote.test",
        "user@example.test",
        "NEEDS-ACTION",
    );
    let (responses, td) = deliver_plain(
        |_| {},
        &[
            ("a@remote.test", broken),
            ("a@remote.test", &elsewhere),
            ("a@remote.test", &publish),
        ],
    )
    .await;
    assert_eq!(accepted(&responses), 3, "{responses:?}");
    assert_eq!(inbox(&td), 3);
    assert!(schedule_inbox(&td.path().join("mail")).is_empty());

    // Mail a Sieve script discards is not looked at either.
    let invite = imip_mail(
        "a@remote.test",
        "REQUEST",
        "a@remote.test",
        "user@example.test",
        "NEEDS-ACTION",
    );
    let (responses, td) = deliver_with_script("discard;", &[("a@remote.test", &invite)]).await;
    assert_eq!(accepted(&responses), 1);
    assert!(schedule_inbox(&td.path().join("mail")).is_empty());
}

#[tokio::test]
async fn imip_replies_apply_only_when_the_sender_is_verified() {
    // A reply claiming to be from the attendee, from a server DMARC does
    // not vouch for: kept in the inbox, the organizer's copy unchanged.
    let spoofed = imip_mail(
        "guest@remote.test",
        "REPLY",
        "user@example.test",
        "guest@remote.test",
        "ACCEPTED",
    );
    let (responses, td) = deliver_plain(
        |db| organize_event(&db.parent().unwrap().join("mail"), "guest@remote.test"),
        &[("guest@remote.test", &spoofed)],
    )
    .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    let mail_root = td.path().join("mail");
    let kept = schedule_inbox(&mail_root);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].contains("METHOD:REPLY"));
    assert!(organized_event(&mail_root).contains("PARTSTAT=NEEDS-ACTION"));

    // The same reply submitted by the attendee's own account here (as
    // webmail's scheduling sends to other domains) is applied.
    let reply = imip_mail(
        "postmaster@example.test",
        "REPLY",
        "user@example.test",
        "postmaster@example.test",
        "ACCEPTED",
    );
    let submit = format!(
        "MAIL FROM:<postmaster@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n{reply}\r\n.\r\nQUIT\r\n"
    );
    let (sent, td) = run_session_from(
        submit.into_bytes(),
        SmtpService::Submission,
        "127.0.0.1:40000",
        |root| {
            organize_event(root, "postmaster@example.test");
            webmail_auth(root, "postmaster@example.test", false)
        },
    )
    .await;
    assert!(
        sent.iter()
            .any(|l| l.starts_with("250 2.0.0 Message accepted")),
        "{sent:?}"
    );
    let mail_root = td.path().join("mail");
    assert_eq!(schedule_inbox(&mail_root).len(), 1);
    let event = organized_event(&mail_root);
    assert!(
        event.contains("PARTSTAT=ACCEPTED;SCHEDULE-STATUS=2.0:mailto:postmaster@example.test"),
        "{event}"
    );

    // An account here cannot answer for another one.
    let (_, td) = run_session_from(
        format!(
            "MAIL FROM:<postmaster@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n{}\r\n.\r\nQUIT\r\n",
            imip_mail(
                "postmaster@example.test",
                "REPLY",
                "user@example.test",
                "guest@example.test",
                "ACCEPTED",
            )
        )
        .into_bytes(),
        SmtpService::Submission,
        "127.0.0.1:40000",
        |root| {
            organize_event(root, "guest@example.test");
            webmail_auth(root, "postmaster@example.test", false)
        },
    )
    .await;
    let mail_root = td.path().join("mail");
    assert_eq!(schedule_inbox(&mail_root).len(), 1);
    assert!(organized_event(&mail_root).contains("PARTSTAT=NEEDS-ACTION"));
}

#[tokio::test]
async fn greylisting_defers_unknown_triples_but_not_submission_or_loopback() {
    let security = || SecurityConfig {
        greylist_enabled: true,
        greylist_delay_secs: 3600,
        ..SecurityConfig::default()
    };
    let script =
        b"EHLO localhost\r\nMAIL FROM:<grey-defers-unknown@sender.test>\r\nRCPT TO:<user@example.test>\r\nQUIT\r\n"
            .to_vec();
    let peer: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();

    let (td, mail_root, db_path) = setup_mailbox();
    let (responses, _td) = run_prepared_session_from(
        script.clone(),
        16 * 1024,
        security(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
        Some(peer),
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|r| r.starts_with("451 4.7.1 Greylisted")),
        "{responses:?}"
    );

    // Loopback peers are exempt.
    let (td, mail_root, db_path) = setup_mailbox();
    let (responses, _td) = run_prepared_session_from(
        script,
        16 * 1024,
        security(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
        Some("127.0.0.1:40000".parse().unwrap()),
    )
    .await;
    assert!(responses.iter().any(|r| r.starts_with("250 2.1.5")));
}

#[tokio::test]
async fn dnsbl_listed_clients_are_rejected_at_mail_from() {
    let listed: std::net::SocketAddr = "203.0.113.50:40000".parse().unwrap();
    let clean: std::net::SocketAddr = "203.0.113.51:40000".parse().unwrap();
    let zone = "bl.test";
    rmail_common::dnsbl::seed_cache(
        listed.ip(),
        zone,
        Some(rmail_common::dnsbl::Listing {
            zone: zone.to_string(),
            code: std::net::Ipv4Addr::new(127, 0, 0, 2),
        }),
    )
    .await;
    rmail_common::dnsbl::seed_cache(clean.ip(), zone, None).await;
    let security = || SecurityConfig {
        dnsbl_zones: vec![zone.to_string()],
        ..SecurityConfig::default()
    };
    let script =
        b"EHLO localhost\r\nMAIL FROM:<a@sender.test>\r\nRCPT TO:<user@example.test>\r\nQUIT\r\n"
            .to_vec();

    let (td, mail_root, db_path) = setup_mailbox();
    let (responses, _td) = run_prepared_session_from(
        script.clone(),
        16 * 1024,
        security(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
        Some(listed),
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|r| r
                .starts_with("554 5.7.1 Service unavailable; client host blocked using bl.test")),
        "{responses:?}"
    );
    assert!(!responses.iter().any(|r| r.starts_with("250 2.1.0")));

    let (td, mail_root, db_path) = setup_mailbox();
    let (responses, _td) = run_prepared_session_from(
        script,
        16 * 1024,
        security(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
        Some(clean),
    )
    .await;
    assert!(responses.iter().any(|r| r.starts_with("250 2.1.0")));
}

fn queued_messages(td: &tempfile::TempDir) -> Vec<String> {
    let queue = td.path().join("mail/outbound/maildrop/queue");
    let mut messages = std::fs::read_dir(queue)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
                .map(|path| std::fs::read_to_string(path).unwrap())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    messages.sort();
    messages
}

#[tokio::test]
async fn forwarded_mail_gets_an_srs_sender_and_bounces_find_their_way_back() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_alias(&db_path, "forward@example.test", &["friend@example.net"]).unwrap();
    let security = SecurityConfig {
        srs_domain: "fwd.example.test".to_string(),
        ..SecurityConfig::default()
    };
    let (responses, td) = run_prepared_session(
        b"EHLO localhost\r\nMAIL FROM:<sender@remote.example>\r\nRCPT TO:<forward@example.test>\r\nDATA\r\nFrom: sender@remote.example\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n"
            .to_vec(),
        32 * 1024,
        security.clone(),
        false,
        SmtpService::Mta,
        td,
        mail_root.clone(),
        db_path.clone(),
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let queued = queued_messages(&td);
    assert_eq!(queued.len(), 1);
    let srs = queued[0]
        .lines()
        .find_map(|line| line.strip_prefix("X-RMail-Envelope-From: "))
        .expect("envelope sender")
        .to_string();
    assert!(srs.starts_with("SRS0="), "{srs}");
    assert!(
        srs.ends_with("=remote.example=sender@fwd.example.test"),
        "{srs}"
    );
    std::fs::remove_dir_all(td.path().join("mail/outbound/maildrop/queue")).unwrap();

    // The next hop bounces to the SRS address; it goes back to the sender.
    let session = format!(
        "EHLO localhost\r\nMAIL FROM:<>\r\nRCPT TO:<{srs}>\r\nRCPT TO:<SRS0=AAAA=AA=remote.example=sender@fwd.example.test>\r\nDATA\r\nSubject: bounce\r\n\r\nbody\r\n.\r\nQUIT\r\n"
    );
    let (responses, td) = run_prepared_session(
        session.into_bytes(),
        32 * 1024,
        security,
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line == "550 5.1.1 Invalid or expired return address\r\n"),
        "{responses:?}"
    );
    let queued = queued_messages(&td);
    assert_eq!(queued.len(), 1, "{responses:?}");
    assert!(
        queued[0].contains("X-RMail-Envelope-To: sender@remote.example\r\n"),
        "{}",
        queued[0]
    );
}

/// An ARF complaint (RFC 5965) about mail `user@example.test` sent.
fn feedback_report(report_id: &str) -> String {
    format!(
        "From: Yahoo FBL <feedback@arf.mail.yahoo.example>\r\n\
         To: postmaster@example.test\r\n\
         Subject: FW: Weekly news\r\n\
         Message-ID: <{report_id}@arf.mail.yahoo.example>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=feedback-report; boundary=\"b1\"\r\n\
         \r\n\
         --b1\r\n\
         Content-Type: text/plain\r\n\
         \r\n\
         This is an email abuse report.\r\n\
         --b1\r\n\
         Content-Type: message/feedback-report\r\n\
         \r\n\
         Feedback-Type: abuse\r\n\
         User-Agent: Yahoo!-Mail-Feedback/2.0\r\n\
         Version: 1\r\n\
         Original-Mail-From: <user@example.test>\r\n\
         Source-IP: 192.0.2.25\r\n\
         \r\n\
         --b1\r\n\
         Content-Type: text/rfc822-headers\r\n\
         \r\n\
         From: User <user@example.test>\r\n\
         Subject: Weekly news\r\n\
         Message-ID: <news-1@example.test>\r\n\
         \r\n\
         --b1--\r\n"
    )
}

#[tokio::test]
async fn feedback_reports_to_configured_addresses_are_delivered_and_recorded() {
    let (td, mail_root, db_path) = setup_mailbox();
    let security = SecurityConfig {
        feedback_addresses: vec!["postmaster".into()],
        ..SecurityConfig::default()
    };
    let input = format!(
        "EHLO arf.mail.yahoo.example\r\n\
         MAIL FROM:<>\r\nRCPT TO:<user@example.test>\r\nDATA\r\n{}.\r\n\
         MAIL FROM:<>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\n{}.\r\n\
         MAIL FROM:<>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\n{}.\r\n\
         QUIT\r\n",
        feedback_report("not-a-feedback-address"),
        feedback_report("r1"),
        feedback_report("r1"),
    );
    let (responses, td) = run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        security,
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path.clone(),
    )
    .await;
    assert_eq!(
        responses
            .iter()
            .filter(|line| line.starts_with("250 2.0.0"))
            .count(),
        3,
        "{responses:?}"
    );
    // Reports are ordinary mail too: both copies to postmaster arrived.
    let inbox = td.path().join("mail/example.test/postmaster/Maildir/new");
    assert_eq!(std::fs::read_dir(inbox).expect("maildir").count(), 2);
    // Only the report to the feedback address is recorded, once.
    let reports = rmail_common::feedback::list(&db_path, None, 10).expect("reports");
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.recipient, "postmaster@example.test");
    assert_eq!(report.feedback_type, "abuse");
    assert_eq!(report.account.as_deref(), Some("user@example.test"));
    assert_eq!(report.attributed_by.as_deref(), Some("original-mail-from"));
    assert_eq!(report.original_subject.as_deref(), Some("Weekly news"));
    // The test peer cannot pass DMARC, so the report is not trusted.
    assert!(!report.authenticated);
}

fn dmarc_aggregate_report(domain: &str, report_id: &str) -> String {
    format!(
        "From: noreply-dmarc@reporter.example\r\n\
         To: postmaster@example.test\r\n\
         Subject: Report Domain: {domain} Submitter: reporter.example Report-ID: {report_id}\r\n\
         Message-ID: <{report_id}@reporter.example>\r\n\
         Date: Mon, 5 Oct 2026 10:00:00 +0000\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/xml\r\n\
         \r\n\
         <feedback><report_metadata><org_name>reporter.example</org_name>\
         <report_id>{report_id}</report_id>\
         <date_range><begin>1790000000</begin><end>1790086399</end></date_range></report_metadata>\
         <policy_published><domain>{domain}</domain><p>none</p></policy_published>\
         <record><row><source_ip>192.0.2.25</source_ip><count>12</count>\
         <policy_evaluated><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row></record>\
         </feedback>\r\n"
    )
}

#[tokio::test]
async fn dmarc_aggregate_reports_about_hosted_domains_are_delivered_and_recorded() {
    let (td, mail_root, db_path) = setup_mailbox();
    let input = format!(
        "EHLO mx.reporter.example\r\n\
         MAIL FROM:<>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\n{}.\r\n\
         MAIL FROM:<>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\n{}.\r\n\
         QUIT\r\n",
        dmarc_aggregate_report("example.test", "r1"),
        dmarc_aggregate_report("elsewhere.example", "r2"),
    );
    let (responses, td) = run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path.clone(),
    )
    .await;
    assert_eq!(
        responses
            .iter()
            .filter(|line| line.starts_with("250 2.0.0"))
            .count(),
        2,
        "{responses:?}"
    );
    // Reports are ordinary mail too.
    let inbox = td.path().join("mail/example.test/postmaster/Maildir/new");
    assert_eq!(std::fs::read_dir(inbox).expect("maildir").count(), 2);

    // The report about the hosted domain was stored (storing it again is a
    // duplicate); the one about someone else's domain was not.
    let parse = |domain, id| {
        rmail_common::dmarc_reports::parse(dmarc_aggregate_report(domain, id).as_bytes())
            .expect("a report")
    };
    let db = std::path::Path::new(&db_path);
    let hosted = parse("example.test", "r1");
    assert_eq!((hosted.messages, hosted.passed), (12, 12));
    assert!(!rmail_common::dmarc_reports::record(db, &hosted, None, 1790100000).unwrap());
    let foreign = parse("elsewhere.example", "r2");
    assert!(rmail_common::dmarc_reports::record(db, &foreign, None, 1790100000).unwrap());
    // The test peer cannot pass DMARC, so the stored report does not count,
    // and neither it nor anything else prompted a feedback-loop suggestion.
    assert!(
        rmail_common::dmarc_reports::summary(db, 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        rmail_common::feedback::unrecorded(db, 0)
            .unwrap()
            .is_empty()
    );
}

fn queued_control_priorities(td: &tempfile::TempDir) -> Vec<i32> {
    let queue = td.path().join("mail/outbound/maildrop/queue");
    std::fs::read_dir(queue)
        .map(|entries| {
            entries
                .filter_map(|entry| {
                    let path = entry.ok()?.path();
                    path.to_string_lossy().ends_with(".eml.json").then(|| {
                        rmail_common::serde_json::from_str::<rmail_common::outbound::QueueControl>(
                            &std::fs::read_to_string(path).unwrap(),
                        )
                        .unwrap()
                        .priority
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn submission_assigns_mixer_priority_and_queues_it() {
    let auth = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let input = format!(
        "EHLO localhost\r\n{auth}\
         MAIL FROM:<user@example.test> MT-PRIORITY=4\r\nRSET\r\n\
         MAIL FROM:<user@example.test> MT-PRIORITY=+1\r\n\
         MAIL FROM:<user@example.test> MT-PRIORITY=7\r\nRCPT TO:<someone@remote.test>\r\n\
         DATA\r\nFrom: user@example.test\r\nSubject: urgent\r\n\r\nbody\r\n.\r\nQUIT\r\n"
    );
    let (responses, td) = run_session_with_policy(
        input.into_bytes(),
        16 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Submission,
    )
    .await;
    assert!(
        responses.contains(&"250-MT-PRIORITY MIXER\r\n".to_string()),
        "{responses:?}"
    );
    assert!(responses.contains(&"250-DELIVERBY 60\r\n".to_string()));
    assert!(!responses.iter().any(|line| line.contains("ETRN")));
    // A MIXER level is accepted as is; others are rounded up to one.
    assert!(responses.contains(&"250 2.1.0 Sender OK\r\n".to_string()));
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("501 5.5.2 Syntax")),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.3.6 4 Sender OK; priority changed")),
        "{responses:?}"
    );
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1, "{responses:?}");
    assert!(queued[0].contains("X-RMail-MT-Priority: 4\r\n"));
    assert!(queued[0].contains(" PRIORITY 4; "), "{}", queued[0]);
    assert_eq!(queued_control_priorities(&td), [4]);
}

#[tokio::test]
async fn untrusted_inbound_clients_may_only_lower_priority() {
    let (td, mail_root, db_path) = setup_mailbox();
    let (responses, td) = run_prepared_session(
        b"EHLO localhost\r\nMAIL FROM:<> MT-PRIORITY=6\r\nRSET\r\n\
          MAIL FROM:<> MT-PRIORITY=-1\r\nRSET\r\n\
          MAIL FROM:<> MT-PRIORITY=-9\r\nRCPT TO:<user@example.test>\r\n\
          DATA\r\nSubject: low\r\n\r\nbody\r\n.\r\n\
          HELO localhost\r\nMAIL FROM:<> MT-PRIORITY=1\r\nQUIT\r\n"
            .to_vec(),
        32 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert!(responses.contains(&"250-MT-PRIORITY MIXER\r\n".to_string()));
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.3.6 0 Sender OK")),
        "a raised priority is cut to normal: {responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.3.6 -4 Sender OK")),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("555 5.5.4 ESMTP parameters require EHLO")),
        "{responses:?}"
    );
    assert_eq!(inbox(&td), 1);
}

#[tokio::test]
async fn deliverby_is_validated_and_queued_as_a_deadline() {
    crate::enable_future_release();
    let auth = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let input = format!(
        "EHLO localhost\r\n{auth}\
         MAIL FROM:<user@example.test> BY=30;R\r\n\
         MAIL FROM:<user@example.test> BY=0;R\r\n\
         MAIL FROM:<user@example.test> BY=600;N HOLDFOR=60\r\n\
         MAIL FROM:<user@example.test> BY=3600;RT\r\nRCPT TO:<someone@remote.test>\r\n\
         DATA\r\nFrom: user@example.test\r\nSubject: soon\r\n\r\nbody\r\n.\r\nQUIT\r\n"
    );
    let before = chrono::Utc::now().timestamp();
    let (responses, td) = run_session_with_policy(
        input.into_bytes(),
        16 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Submission,
    )
    .await;
    let after = chrono::Utc::now().timestamp();
    for expected in [
        "555 5.5.4 BY time is below the minimum of 60 seconds",
        "501 5.5.2 Syntax",
        "501 5.5.4 DELIVERBY cannot be combined with FUTURERELEASE",
        "250 2.0.0 Message accepted",
    ] {
        assert!(
            responses.iter().any(|line| line.starts_with(expected)),
            "{expected}: {responses:?}"
        );
    }
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1);
    let deadline = queued[0]
        .lines()
        .find_map(|line| line.strip_prefix("X-RMail-Deliver-By: "))
        .and_then(|value| value.strip_suffix(";RT"))
        .and_then(|value| value.parse::<i64>().ok())
        .expect("deadline in the spool metadata");
    assert!((before + 3600..=after + 3600).contains(&deadline));

    // LMTP is final delivery and offers neither extension.
    let (lmtp, _) = run_session_with_policy(
        b"LHLO localhost\r\nMAIL FROM:<> BY=600;N\r\nMAIL FROM:<> MT-PRIORITY=1\r\nQUIT\r\n"
            .to_vec(),
        16 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Lmtp,
    )
    .await;
    assert!(!lmtp.iter().any(|line| line.contains("DELIVERBY")));
    assert_eq!(
        lmtp.iter()
            .filter(|line| line.starts_with("555 5.5.4 Unsupported"))
            .count(),
        2,
        "{lmtp:?}"
    );
}

#[tokio::test]
async fn etrn_replies_follow_rfc_1985_without_disclosing_the_queue() {
    let (responses, td) = run_session(
        b"ETRN etrn-early.test\r\nEHLO localhost\r\n\
          ETRN example.test\r\nETRN #uucp\r\nETRN @com\r\nETRN\r\n\
          ETRN etrn-remote.test\r\nETRN @etrn-sub.test\r\n\
          MAIL FROM:<>\r\nETRN etrn-remote.test\r\nQUIT\r\n"
            .to_vec(),
        16 * 1024,
    )
    .await;
    let expected = [
        "503 5.5.1 Send HELO/EHLO first",
        "250-ETRN",
        "459 4.7.1 Node example.test not allowed: mail for it is delivered here",
        "459 4.7.1 Node #uucp not allowed: named queues are not supported",
        "501 5.5.4 Syntax: ETRN [@]domain",
        "501 5.5.2 Syntax error",
        "250 2.0.0 OK, queuing for node etrn-remote.test started",
        "250 2.0.0 OK, queuing for node @etrn-sub.test started",
        "503 5.5.1 ETRN not permitted during a mail transaction",
    ];
    for line in expected {
        assert!(
            responses.iter().any(|response| response.starts_with(line)),
            "{line}: {responses:?}"
        );
    }
    let mut requests = rmail_common::etrn::take_requests(&td.path().join("mail")).unwrap();
    requests.sort_by_key(rmail_common::etrn::Node::display);
    assert_eq!(
        requests,
        [
            rmail_common::etrn::Node::Subdomains("etrn-sub.test".into()),
            rmail_common::etrn::Node::Domain("etrn-remote.test".into()),
        ]
    );

    // Submission does not offer it.
    let (submission, _) = run_session_with_policy(
        b"EHLO localhost\r\nETRN etrn-remote.test\r\nQUIT\r\n".to_vec(),
        16 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Submission,
    )
    .await;
    assert!(
        submission
            .iter()
            .any(|line| line.starts_with("502 5.5.1 ETRN is not available")),
        "{submission:?}"
    );
}

#[tokio::test]
async fn authenticated_etrn_clients_get_message_counts() {
    let (td, mail_root, db_path) = setup_mailbox();
    for recipient in ["a@etrn-counted.test", "b@etrn-counted.test"] {
        rmail_common::outbound::queue_outbound(
            &mail_root,
            recipient,
            b"Subject: t\r\n\r\nbody\r\n",
            None,
        )
        .unwrap();
    }
    let auth = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let (responses, _) = run_prepared_session(
        format!(
            "EHLO localhost\r\n{auth}ETRN etrn-counted.test\r\nETRN etrn-empty.test\r\nQUIT\r\n"
        )
        .into_bytes(),
        16 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert!(
        responses.iter().any(|line| line
            == "253 2.0.0 OK, 2 pending messages for node etrn-counted.test started\r\n"),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line == "251 2.0.0 OK, no messages waiting for node etrn-empty.test\r\n"),
        "{responses:?}"
    );
}

// ---------------------------------------------------------------------------
// BURL (RFC 4468) with URLAUTH URLs (RFC 4467)

const DRAFT: &[u8] = b"From: User <user@example.test>\r\nTo: user@example.test\r\nSubject: saved draft\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\ndraft body\r\n--b--\r\n";
const USER_AUTH: &str = "AUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";

/// A mailbox fixture with the draft saved in user@'s and postmaster@'s
/// Drafts.
fn setup_drafts() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let (td, mail_root, db_path) = setup_mailbox();
    for local in ["user", "postmaster"] {
        rmail_common::imap_state::append_message(
            &mail_root,
            "example.test",
            local,
            "Drafts",
            DRAFT,
            Vec::new(),
        )
        .expect("save draft");
    }
    (td, mail_root, db_path)
}

/// GENURLAUTH as `user` (the code imapd runs for it) for `path` in the
/// user's namespace on this host.
fn authorize(mail_root: &Path, db_path: &Path, user: &str, path: &str) -> String {
    let rump = format!(
        "imap://{}@{}/{path}",
        user.replace('@', "%40"),
        rmail_common::config::system_hostname()
    );
    rmail_common::urlauth::generate(mail_root, Some(db_path), user, &rump, "INTERNAL")
        .expect("GENURLAUTH")
}

fn inbox_messages(mail_root: &Path) -> Vec<Vec<u8>> {
    let (_, messages) =
        rmail_common::imap_state::load_folder(mail_root, "example.test", "user", "INBOX")
            .expect("load inbox");
    messages
        .into_iter()
        .map(|message| std::fs::read(message.path).expect("read message"))
        .collect()
}

/// Run `input` on an encrypted submission session; the fixture directory
/// is returned so the store can be inspected.
async fn submit(
    input: String,
    security: SecurityConfig,
    td: tempfile::TempDir,
    mail_root: std::path::PathBuf,
    db_path: std::path::PathBuf,
) -> (Vec<String>, tempfile::TempDir) {
    run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        security,
        true,
        SmtpService::Submission,
        td,
        mail_root,
        db_path,
    )
    .await
}

#[tokio::test]
async fn burl_submits_a_saved_draft_without_uploading_it() {
    let (td, mail_root, db_path) = setup_drafts();
    let url = authorize(
        &mail_root,
        &db_path,
        "user@example.test",
        "Drafts/;UID=1;URLAUTH=submit+user%40example.test",
    );
    let transaction = "MAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\n";
    let input = format!("EHLO c\r\n{USER_AUTH}EHLO c\r\n{transaction}BURL {url} LAST\r\nQUIT\r\n");
    // The usual submission checks apply to BURL content too.
    let security = SecurityConfig {
        submission_require_from_alignment: true,
        ..SecurityConfig::default()
    };
    let (responses, _td) = submit(input, security, td, mail_root.clone(), db_path).await;
    // Bare BURL before AUTH, `BURL imap` after.
    let burl = responses
        .iter()
        .filter(|line| line.starts_with("250-BURL"))
        .collect::<Vec<_>>();
    assert_eq!(burl, ["250-BURL\r\n", "250-BURL imap\r\n"], "{responses:?}");
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let inbox = inbox_messages(&mail_root);
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].starts_with(b"Return-Path: <user@example.test>\r\n"));
    assert!(inbox[0].ends_with(DRAFT));
    // The URL is a credential: tracking records the command without it.
    let token = &url[url.rfind(':').unwrap() + 1..];
    let events = TRACKING_TEST_EVENTS.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.detail.as_deref() == Some("BURL [REDACTED] LAST"))
    );
    assert!(!events.iter().any(|event| {
        event
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains(token))
    }));
}

#[tokio::test]
async fn burl_content_from_another_sender_fails_from_alignment() {
    let (td, mail_root, db_path) = setup_drafts();
    rmail_common::imap_state::append_message(
        &mail_root,
        "example.test",
        "user",
        "Drafts",
        b"From: Other <other@example.test>\r\nSubject: forged\r\n\r\nbody\r\n",
        Vec::new(),
    )
    .expect("save forged draft");
    let url = authorize(
        &mail_root,
        &db_path,
        "user@example.test",
        "Drafts/;UID=2;URLAUTH=submit+user%40example.test",
    );
    let input = format!(
        "EHLO c\r\n{USER_AUTH}MAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\nBURL {url} LAST\r\nQUIT\r\n"
    );
    let security = SecurityConfig {
        submission_require_from_alignment: true,
        ..SecurityConfig::default()
    };
    let (responses, _td) = submit(input, security, td, mail_root.clone(), db_path).await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("553 5.7.1 From address not owned")),
        "{responses:?}"
    );
    assert!(inbox_messages(&mail_root).is_empty());
}

/// A draft whose From field could not be kept is not sent, also where any
/// address may stand in From.
#[tokio::test]
async fn a_draft_from_nobody_is_not_sent() {
    let (td, mail_root, db_path) = setup_drafts();
    let from = rmail_common::compose::UNKNOWN_SENDER;
    let transaction = |from: &str| {
        format!(
            "MAIL FROM:<postmaster@example.test>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nFrom: Jo <{from}>\r\nSubject: test\r\n\r\nbody\r\n.\r\n"
        )
    };
    // As postmaster: the other tests share how many messages the user may send in a minute.
    let auth = "AUTH PLAIN AHBvc3RtYXN0ZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let input = format!(
        "EHLO c\r\n{auth}{}{}QUIT\r\n",
        transaction(from),
        transaction("jo@x.test")
    );
    let security = SecurityConfig::default();
    assert!(!security.submission_require_from_alignment);
    let (responses, _td) = submit(input, security, td, mail_root.clone(), db_path).await;
    let refused = |line: &&String| line.starts_with("553 5.7.1 The draft does not say who");
    assert_eq!(responses.iter().filter(refused).count(), 1, "{responses:?}");
    // The session goes on, and only the other one is there.
    let inbox = inbox_messages(&mail_root);
    assert_eq!(inbox.len(), 1, "{responses:?}");
    assert!(!String::from_utf8_lossy(&inbox[0]).contains(from));
}

#[tokio::test]
async fn burl_and_bdat_chunks_combine_into_one_message() {
    let (td, mail_root, db_path) = setup_drafts();
    let body = authorize(
        &mail_root,
        &db_path,
        "user@example.test",
        "Drafts/;UID=1/;SECTION=TEXT;URLAUTH=authuser",
    );
    let header = "From: user@example.test\r\nSubject: forwarded body\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n";
    let input = format!(
        "EHLO c\r\n{USER_AUTH}MAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\nBDAT {}\r\n{header}BURL {body} LAST\r\nQUIT\r\n",
        header.len()
    );
    let (responses, _td) = submit(
        input,
        SecurityConfig::default(),
        td,
        mail_root.clone(),
        db_path,
    )
    .await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 BDAT chunk received")),
        "{responses:?}"
    );
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("250 2.0.0 Message accepted")),
        "{responses:?}"
    );
    let inbox = inbox_messages(&mail_root);
    assert_eq!(inbox.len(), 1);
    let expected =
        format!("{header}--b\r\nContent-Type: text/plain\r\n\r\ndraft body\r\n--b--\r\n");
    assert!(
        inbox[0].ends_with(expected.as_bytes()),
        "{}",
        String::from_utf8_lossy(&inbox[0])
    );
}

#[tokio::test]
async fn burl_chunks_before_last_wait_and_data_cannot_follow() {
    let (td, mail_root, db_path) = setup_drafts();
    let url = authorize(
        &mail_root,
        &db_path,
        "user@example.test",
        "Drafts/;UID=1/;SECTION=HEADER;URLAUTH=authuser",
    );
    let input = format!(
        "EHLO c\r\n{USER_AUTH}MAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\nBURL {url}\r\nDATA\r\nBDAT 6 LAST\r\nbody\r\nQUIT\r\n"
    );
    let (responses, _td) = submit(
        input,
        SecurityConfig::default(),
        td,
        mail_root.clone(),
        db_path,
    )
    .await;
    for expected in [
        "250 2.5.0 Waiting for additional BURL or BDAT commands",
        "503 5.5.1 DATA not permitted after BDAT",
        "250 2.0.0 Message accepted",
    ] {
        assert!(
            responses.iter().any(|line| line.starts_with(expected)),
            "{expected}: {responses:?}"
        );
    }
    let inbox = inbox_messages(&mail_root);
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].ends_with(b"Content-Type: multipart/mixed; boundary=b\r\n\r\nbody\r\n"));
}

#[tokio::test]
async fn burl_refuses_urls_the_client_may_not_send() {
    let (td, mail_root, db_path) = setup_drafts();
    let own = |access: &str| {
        authorize(
            &mail_root,
            &db_path,
            "user@example.test",
            &format!("Drafts/;UID=1;URLAUTH={access}"),
        )
    };
    let submit_url = own("submit+user%40example.test");
    // Another account's submit+ URL for its own namespace.
    let theirs = authorize(
        &mail_root,
        &db_path,
        "postmaster@example.test",
        "Drafts/;UID=1;URLAUTH=submit+postmaster%40example.test",
    );
    let mut flipped = submit_url.clone();
    let last = if flipped.ends_with('0') { "1" } else { "0" };
    flipped.replace_range(flipped.len() - 1.., last);
    let host = rmail_common::config::system_hostname();
    let cases = [
        (own("user+user%40example.test"), "554 5.7.0"),
        (own("submit+postmaster%40example.test"), "554 5.7.0"),
        (theirs, "554 5.7.0"),
        (flipped, "554 5.6.6"),
        (submit_url.replace(";UID=1", ";UID=9"), "554 5.6.6"),
        (
            format!("imap://user%40example.test@{host}/Drafts/;UID=1"),
            "554 5.7.8",
        ),
        (
            submit_url.replacen(&host, "elsewhere.example", 1),
            "554 5.7.8",
        ),
    ];
    let mut input = format!("EHLO c\r\n{USER_AUTH}");
    for (url, _) in &cases {
        input.push_str(&format!(
            "MAIL FROM:<user@example.test>\r\nRCPT TO:<user@example.test>\r\nBURL {url} LAST\r\n"
        ));
    }
    // A refused chunk abandons the transaction; BURL then needs MAIL again.
    input.push_str(&format!("BURL {submit_url} LAST\r\nQUIT\r\n"));
    let (responses, _td) = submit(
        input,
        SecurityConfig::default(),
        td,
        mail_root.clone(),
        db_path,
    )
    .await;
    let failures = responses
        .iter()
        .filter(|line| line.starts_with("554 ") || line.starts_with("503 "))
        .collect::<Vec<_>>();
    assert_eq!(failures.len(), cases.len() + 1, "{responses:?}");
    for ((_, code), line) in cases.iter().zip(&failures) {
        assert!(line.starts_with(code), "expected {code}, got {line}");
    }
    assert!(failures[cases.len()].starts_with("503 5.5.1 MAIL required before BURL"));
    assert!(inbox_messages(&mail_root).is_empty());
}

/// A mail app may send a draft that was written in webmail.
#[tokio::test]
async fn a_draft_is_submitted_as_webmail_was_to_protect_it() {
    // Not user@, whose messages of a minute the other tests need.
    let auth = "AUTH PLAIN AHBvc3RtYXN0ZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n";
    let encrypted = "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b--\r\n";
    let plain = "\r\nHello.\r\n";
    for (choice, body, sent) in [
        ("encrypt; pgp", plain, false),
        ("sign", plain, false),
        ("later", plain, false),
        ("encrypt; pgp", encrypted, true),
        ("none", plain, true),
    ] {
        let (td, mail_root, db_path) = setup_mailbox();
        let message = format!(
            "From: postmaster@example.test\r\nSubject: Boats\r\nx-rmail-draft-protection:\r\n {choice}\r\n{body}"
        );
        let transaction = "MAIL FROM:<postmaster@example.test>\r\nRCPT TO:<user@example.test>\r\n";
        let input = format!(
            "EHLO c\r\n{auth}{transaction}DATA\r\n{message}.\r\n{transaction}BDAT {} LAST\r\n{message}QUIT\r\n",
            message.len()
        );
        let (responses, _td) = submit(
            input,
            SecurityConfig::default(),
            td,
            mail_root.clone(),
            db_path,
        )
        .await;
        let refused = responses
            .iter()
            .filter(|line| line.starts_with("554 5.7.1 This draft is to be signed or encrypted"))
            .count();
        assert_eq!(refused, if sent { 0 } else { 2 }, "{choice}: {responses:?}");
        let delivered = inbox_messages(&mail_root);
        assert_eq!(delivered.len(), 2 - refused, "{choice}: {responses:?}");
        for message in delivered {
            let message = String::from_utf8_lossy(&message).to_ascii_lowercase();
            assert!(message.contains("subject: boats"), "{message}");
            assert!(!message.contains("x-rmail-draft"), "{message}");
        }
    }
}

#[tokio::test]
async fn burl_needs_an_authenticated_submission_session() {
    let (td, mail_root, db_path) = setup_drafts();
    let url = authorize(
        &mail_root,
        &db_path,
        "user@example.test",
        "Drafts/;UID=1;URLAUTH=authuser",
    );
    let input = format!(
        "EHLO c\r\nMAIL FROM:<sender@remote.example>\r\nRCPT TO:<user@example.test>\r\nBURL {url} LAST\r\nQUIT\r\n"
    );
    let (responses, _td) = run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root.clone(),
        db_path,
    )
    .await;
    assert!(!responses.iter().any(|line| line.starts_with("250-BURL")));
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("502 5.5.1 BURL requires authenticated submission")),
        "{responses:?}"
    );
    assert!(inbox_messages(&mail_root).is_empty());

    // On submission, BURL before RCPT is a sequencing error.
    let (td, mail_root, db_path) = setup_drafts();
    let input = format!(
        "EHLO c\r\n{USER_AUTH}MAIL FROM:<user@example.test>\r\nBURL {url} LAST\r\nBURL\r\nQUIT\r\n"
    );
    let (responses, _td) = submit(input, SecurityConfig::default(), td, mail_root, db_path).await;
    assert!(
        responses
            .iter()
            .any(|line| line.starts_with("503 5.5.0 Valid RCPT TO required before BURL")),
        "{responses:?}"
    );
    assert!(
        responses.iter().any(|line| line.starts_with("501 5.5.2")),
        "{responses:?}"
    );
}

#[tokio::test]
async fn jmap_vacation_response_can_answer_only_contacts() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::set_vacation_response(
        &db_path,
        "user@example.test",
        &rmail_common::db::VacationResponse {
            enabled: true,
            text_body: Some("Away".to_string()),
            contacts_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    {
        use rmail_common::dav::store::{self, Kind};
        let conn = rmail_common::jmap::store::open(&mail_root, "example.test", "user").unwrap();
        let book = store::collections(&conn, Kind::AddressBook)
            .unwrap()
            .remove(0);
        store::put(
            &conn,
            &book,
            "friend.vcf",
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:friend\r\nFN:Friend\r\nEMAIL;TYPE=home:Friend@Re\r\n mote.test\r\nEND:VCARD\r\n",
            &|_| true,
        )
        .unwrap()
        .unwrap();
        assert!(!store::address_book_has(&conn, "end@remote.test").unwrap());
    }
    let mut input = String::from("EHLO localhost\r\n");
    for from in ["stranger@remote.test", "friend@remote.test"] {
        input.push_str(&format!(
            "MAIL FROM:<{from}>\r\nRCPT TO:<user@example.test>\r\nDATA\r\nFrom: {from}\r\nTo: user@example.test\r\nSubject: hi\r\n\r\nb\r\n.\r\n"
        ));
    }
    input.push_str("QUIT\r\n");
    let (responses, td) = run_prepared_session(
        input.into_bytes(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root,
        db_path,
    )
    .await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    let queued = queued_eml(&td);
    assert_eq!(queued.len(), 1, "only the contact gets a reply: {queued:?}");
    assert!(queued[0].contains("friend@remote.test"), "{}", queued[0]);
}

#[tokio::test]
async fn journaled_domains_keep_a_copy_in_their_archive() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_mailbox(
        &db_path,
        "archive@example.test",
        Some("plain:password"),
        None,
        None,
    )
    .unwrap();
    rmail_common::journal::set(&db_path, "example.test", Some("archive@example.test")).unwrap();
    let input = "EHLO localhost\r\n\
        MAIL FROM:<a@remote.test>\r\nRCPT TO:<user@example.test>\r\nRCPT TO:<postmaster@example.test>\r\nDATA\r\nFrom: a@remote.test\r\nTo: user@example.test\r\nSubject: one\r\n\r\nfirst\r\n.\r\n\
        MAIL FROM:<a@remote.test>\r\nRCPT TO:<user@example.test>\r\nRCPT TO:<archive@example.test>\r\nDATA\r\nFrom: a@remote.test\r\nSubject: two\r\n\r\nsecond\r\n.\r\n\
        QUIT\r\n";
    let (responses, td) = run_prepared_session(
        input.as_bytes().to_vec(),
        64 * 1024,
        SecurityConfig::default(),
        false,
        SmtpService::Mta,
        td,
        mail_root.clone(),
        db_path,
    )
    .await;
    assert_eq!(accepted(&responses), 2, "{responses:?}");
    assert_eq!(inbox(&td), 2);
    let (_, archived) =
        rmail_common::imap_state::load_folder(&mail_root, "example.test", "archive", "INBOX")
            .unwrap();
    assert_eq!(
        archived.len(),
        2,
        "one journal copy, and the message sent to it directly"
    );
    let texts: Vec<String> = archived
        .iter()
        .map(|m| String::from_utf8_lossy(&std::fs::read(&m.path).unwrap()).into_owned())
        .collect();
    let journal = texts.iter().find(|t| t.contains("Subject: one")).unwrap();
    assert!(
        journal.starts_with("X-Rmail-Journal: inbound; domain=example.test\r\n"),
        "{journal}"
    );
    assert!(journal.contains("X-Rmail-Journal-Sender: <a@remote.test>"));
    assert!(
        journal.contains("X-Rmail-Journal-Recipient: <user@example.test>")
            && journal.contains("X-Rmail-Journal-Recipient: <postmaster@example.test>"),
        "every envelope recipient, as Bcc would be"
    );
    let direct = texts.iter().find(|t| t.contains("Subject: two")).unwrap();
    assert!(
        !direct.contains("X-Rmail-Journal:"),
        "no second copy when the archive was a recipient"
    );
}

#[tokio::test]
async fn mail_sent_from_a_journaled_domain_is_journaled_as_outbound() {
    let (td, mail_root, db_path) = setup_mailbox();
    rmail_common::db::add_mailbox(
        &db_path,
        "archive@example.test",
        Some("plain:password"),
        None,
        None,
    )
    .unwrap();
    rmail_common::journal::set(&db_path, "example.test", Some("archive@example.test")).unwrap();
    let input = "EHLO localhost\r\nAUTH PLAIN AHVzZXJAZXhhbXBsZS50ZXN0AHBhc3N3b3Jk\r\n\
        MAIL FROM:<user@example.test>\r\nRCPT TO:<friend@remote.test>\r\nDATA\r\nFrom: user@example.test\r\nTo: friend@remote.test\r\nSubject: out\r\n\r\nbody\r\n.\r\nQUIT\r\n";
    let (responses, _td) = run_prepared_session(
        input.as_bytes().to_vec(),
        64 * 1024,
        SecurityConfig::default(),
        true,
        SmtpService::Submission,
        td,
        mail_root.clone(),
        db_path,
    )
    .await;
    assert_eq!(accepted(&responses), 1, "{responses:?}");
    let (_, archived) =
        rmail_common::imap_state::load_folder(&mail_root, "example.test", "archive", "INBOX")
            .unwrap();
    assert_eq!(archived.len(), 1);
    let copy = String::from_utf8_lossy(&std::fs::read(&archived[0].path).unwrap()).into_owned();
    assert!(
        copy.starts_with("X-Rmail-Journal: outbound; domain=example.test\r\n"),
        "{copy}"
    );
    assert!(copy.contains("X-Rmail-Journal-Recipient: <friend@remote.test>"));
}

/// A client that is still sending hears why it is refused.
#[tokio::test]
async fn the_last_answer_arrives() {
    let (_td, mail_root, db_path) = setup_mailbox();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let task = tokio::spawn(super::session::process_stream_with_bindings(
        Box::new(server),
        mail_root.to_string_lossy().to_string(),
        None,
        Some(db_path.to_string_lossy().to_string()),
        None,
        false,
        false,
        true,
        Arc::new(SecurityConfig::default()),
        SmtpService::Mta,
        None,
        None,
        None,
        None,
    ));
    let mut data = b"EHLO localhost\r\nBDAT 99999999999999999999999 LAST\r\n".to_vec();
    data.resize(200_000, b'x');
    for _ in 0..2 {
        client.write_all(&data).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let mut answers = String::new();
    client.read_to_string(&mut answers).await.unwrap();
    assert!(answers.contains("\r\n503 5.5.1 "), "{answers}");
    drop(client);
    task.await.unwrap().unwrap();
}
