use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
use rmail_common::access::Access;
use rmail_common::auth::{
    ChannelBindings, LoginExchange, PasswordAuthResult, PasswordSaslExchange, PasswordSaslProgress,
    PlainExchange, ScramChannelBindingPolicy, ScramClientFirstError,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::{AUTH_CONTINUATION_TIMEOUT, protocol};

/// SASL mechanism webmail uses to submit as its signed-in user. Never
/// advertised; accepted only over loopback on the submission service.
pub(crate) const WEBMAIL_MECHANISM: &str = "X-RMAIL-WEBMAIL";

pub(crate) struct Outcome {
    pub(crate) authenticated_user: Option<Access>,
    pub(crate) disconnected: bool,
}

pub(crate) async fn handle_password<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    mechanism: &str,
    initial_response: Option<&str>,
    db_path: Option<&String>,
    peer: Option<SocketAddr>,
) -> Outcome {
    let mut exchange: Box<dyn PasswordSaslExchange> = match mechanism {
        "PLAIN" => Box::new(PlainExchange::default()),
        "LOGIN" => Box::new(LoginExchange::default()),
        _ => {
            return failure(
                reader,
                b"504 5.5.4 Unrecognized authentication mechanism\r\n",
            )
            .await;
        }
    };
    let credentials = match run_exchange(reader, exchange.as_mut(), initial_response).await {
        Ok(credentials) => credentials,
        Err(ExchangeError::Disconnected) => {
            return Outcome {
                authenticated_user: None,
                disconnected: true,
            };
        }
        Err(ExchangeError::Timeout) => {
            return failure(reader, b"454 4.7.0 Authentication exchange timed out\r\n").await;
        }
        Err(ExchangeError::Cancelled) => {
            return failure(reader, b"501 5.7.0 Authentication canceled\r\n").await;
        }
        Err(ExchangeError::TooLong) => {
            return failure(reader, b"500 5.5.2 AUTH response line too long\r\n").await;
        }
        Err(ExchangeError::Invalid) => {
            return failure(reader, b"501 5.5.2 Invalid AUTH response\r\n").await;
        }
    };

    // A name SASLprep rejects is empty here and matches no account.
    let normalized_authcid =
        rmail_common::auth::normalize_login_name(&credentials.authcid).unwrap_or_default();
    if credentials.authzid.as_ref().is_some_and(|authzid| {
        rmail_common::auth::normalize_login_name(authzid).ok() != Some(normalized_authcid.clone())
    }) {
        record_failure(peer);
        return failure(
            reader,
            b"535 5.7.8 Authorization identity is not permitted\r\n",
        )
        .await;
    }

    match rmail_common::auth::authenticate_password(
        db_path,
        &normalized_authcid,
        &credentials.password,
    )
    .await
    {
        PasswordAuthResult::Success(mailbox) => {
            if let Some(peer) = peer {
                crate::reset_auth_failures(peer.ip());
            }
            if write_reply(reader, b"235 2.7.0 Authentication succeeded\r\n")
                .await
                .is_err()
            {
                return Outcome {
                    authenticated_user: None,
                    disconnected: true,
                };
            }
            Outcome {
                authenticated_user: Some(Access::to(&mailbox)),
                disconnected: false,
            }
        }
        PasswordAuthResult::Rejected => {
            record_failure(peer);
            failure(reader, b"535 5.7.8 Authentication credentials invalid\r\n").await
        }
        PasswordAuthResult::Unavailable { mailbox, message } => {
            rmail_common::structured_log!(
                "error", "smtpd", "sasl_verification_failed",
                { "peer": peer.map(|address| address.to_string()), "mechanism": mechanism, "mailbox": mailbox.as_ref().map(|mailbox| mailbox.address.as_str()), "error": message }
            );
            failure(reader, b"454 4.7.0 Temporary authentication failure\r\n").await
        }
    }
}

/// `AUTH X-RMAIL-WEBMAIL <base64(user NUL secret)>`: the secret must match
/// the local webmail submission key and the user must be a mailbox. The
/// caller has checked that the peer is loopback.
///
/// All users of webmail, and the scheduled mail of all accounts, share that
/// address. So whoever knows the secret is neither held to the login
/// throttle nor counted by it: it cannot be guessed, and an account that no
/// longer exists says nothing about the others.
pub(crate) async fn handle_webmail<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    initial_response: Option<&str>,
    db_path: Option<&String>,
    peer: Option<SocketAddr>,
    mail_root: &std::path::Path,
) -> Outcome {
    let Some(decoded) = initial_response.and_then(|wire| BASE64_ENGINE.decode(wire).ok()) else {
        return failure(reader, b"501 5.5.2 Invalid AUTH response\r\n").await;
    };
    let mut parts = decoded.splitn(2, |&byte| byte == 0);
    let (Some(user), Some(secret)) = (parts.next(), parts.next()) else {
        return failure(reader, b"501 5.5.2 Invalid AUTH response\r\n").await;
    };
    let key = match rmail_common::runtime::webmail_submission_key(mail_root) {
        Ok(key) => key,
        Err(error) => {
            rmail_common::structured_log!("error", "smtpd", "webmail_key_unavailable", { "error": format!("{error:#}") });
            return failure(reader, b"454 4.7.0 Temporary authentication failure\r\n").await;
        }
    };
    if !rmail_common::runtime::constant_time_eq(secret, key.as_bytes()) {
        if let Some(remaining) =
            peer.and_then(|peer| crate::limits::auth_block_remaining(peer.ip()))
        {
            let message = format!(
                "454 4.7.1 Too many failed auth attempts; try again in {}s\r\n",
                remaining.as_secs()
            );
            return failure(reader, message.as_bytes()).await;
        }
        record_failure(peer);
        // Not 535: the account is not to blame, and its scheduled mail has
        // to wait until the services agree on the secret again.
        rmail_common::structured_log!("error", "smtpd", "webmail_secret_wrong", { "peer": peer.map(|peer| peer.to_string()) });
        return failure(reader, b"454 4.7.0 Temporary authentication failure\r\n").await;
    }
    let user = String::from_utf8_lossy(user);
    let normalized = rmail_common::auth::normalize_login_name(&user).unwrap_or_default();
    let mailbox = match rmail_common::auth::lookup_mailbox(db_path, &normalized).await {
        Ok(Some(mailbox)) => mailbox,
        Ok(None) => {
            let reply = format!("{}\r\n", rmail_common::local_submit::UNKNOWN_ACCOUNT);
            return failure(reader, reply.as_bytes()).await;
        }
        Err(error) => {
            rmail_common::structured_log!("error", "smtpd", "webmail_mailbox_lookup_failed", { "error": error.to_string() });
            let reply = match rmail_common::sqlite_pool::is_busy(&error) {
                true => rmail_common::local_submit::BUSY_ACCOUNTS,
                false => "454 4.7.0 Temporary authentication failure",
            };
            return failure(reader, format!("{reply}\r\n").as_bytes()).await;
        }
    };
    if write_reply(reader, b"235 2.7.0 Authentication succeeded\r\n")
        .await
        .is_err()
    {
        return disconnected();
    }
    Outcome {
        authenticated_user: Some(Access::to(&mailbox)),
        disconnected: false,
    }
}

pub(crate) async fn handle_oauth<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    mechanism: &str,
    initial_response: Option<&str>,
    db_path: Option<&String>,
    peer: Option<SocketAddr>,
    validator: &rmail_common::oauth::OAuthValidator,
) -> Outcome {
    let wire = match initial_response {
        Some(response) => response.to_string(),
        None => {
            if write_reply(reader, b"334 \r\n").await.is_err() {
                return disconnected();
            }
            match read_response(reader).await {
                Ok(response) => response,
                Err(error) => return exchange_failure(reader, error).await,
            }
        }
    };
    let decoded = match BASE64_ENGINE.decode(wire.as_bytes()) {
        Ok(decoded) => decoded,
        Err(_) => return failure(reader, b"501 5.5.2 Invalid OAuth SASL response\r\n").await,
    };
    let credentials = match rmail_common::oauth::parse_oauth_sasl_response(mechanism, &decoded) {
        Ok(credentials) => credentials,
        Err(_) => return failure(reader, b"501 5.5.2 Invalid OAuth SASL response\r\n").await,
    };
    let identity = match validator
        .validate(&credentials.token, credentials.asserted_identity.as_deref())
        .await
    {
        rmail_common::oauth::OAuthValidation::Active { identity } => identity,
        rmail_common::oauth::OAuthValidation::Rejected => {
            record_failure(peer);
            return oauth_failure_exchange(
                reader,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        }
        rmail_common::oauth::OAuthValidation::Unavailable(error) => {
            rmail_common::structured_log!("error", "smtpd", "oauth_introspection_failed", { "peer": peer.map(|address| address.to_string()), "mechanism": mechanism, "error": error });
            return oauth_failure_exchange(
                reader,
                b"454 4.7.0 Temporary authentication failure\r\n",
            )
            .await;
        }
    };
    let mailbox = match rmail_common::auth::lookup_mailbox(db_path, &identity).await {
        Ok(Some(mailbox)) => mailbox,
        Ok(None) => {
            record_failure(peer);
            return oauth_failure_exchange(
                reader,
                b"535 5.7.8 Authentication credentials invalid\r\n",
            )
            .await;
        }
        Err(error) => {
            rmail_common::structured_log!("error", "smtpd", "oauth_mailbox_lookup_failed", { "peer": peer.map(|address| address.to_string()), "mechanism": mechanism, "error": error.to_string() });
            return oauth_failure_exchange(
                reader,
                b"454 4.7.0 Temporary authentication failure\r\n",
            )
            .await;
        }
    };
    if let Some(peer) = peer {
        crate::reset_auth_failures(peer.ip());
    }
    if write_reply(reader, b"235 2.7.0 Authentication succeeded\r\n")
        .await
        .is_err()
    {
        return disconnected();
    }
    Outcome {
        authenticated_user: Some(Access::to(&mailbox)),
        disconnected: false,
    }
}

async fn oauth_failure_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    terminal_reply: &[u8],
) -> Outcome {
    let challenge = BASE64_ENGINE.encode(br#"{"status":"401","schemes":"bearer","scope":""}"#);
    if write_reply(reader, format!("334 {challenge}\r\n").as_bytes())
        .await
        .is_err()
    {
        return disconnected();
    }
    match read_response(reader).await {
        Ok(_) | Err(ExchangeError::Cancelled) => failure(reader, terminal_reply).await,
        Err(error) => exchange_failure(reader, error).await,
    }
}

pub(crate) async fn handle_scram<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    initial_response: Option<&str>,
    db_path: Option<&String>,
    peer: Option<SocketAddr>,
    policy: ScramChannelBindingPolicy,
    channel_bindings: &ChannelBindings,
) -> Outcome {
    let first_wire = match initial_response {
        Some(response) => response.to_string(),
        None => {
            if write_reply(reader, b"334 \r\n").await.is_err() {
                return disconnected();
            }
            match read_response(reader).await {
                Ok(response) => response,
                Err(error) => return exchange_failure(reader, error).await,
            }
        }
    };
    let first_message = match decode_sasl_message(&first_wire) {
        Some(message) => message,
        None => return failure(reader, b"501 5.5.2 Invalid SCRAM client-first message\r\n").await,
    };
    let client_first =
        match rmail_common::auth::parse_scram_client_first_with_policy(&first_message, policy) {
            Ok(first) => first,
            // RFC 5802 section 6: "y" means the client supports channel
            // binding but believes the server does not. Having advertised
            // -PLUS, that can only be a downgrade of the mechanism list.
            Err(ScramClientFirstError::ChannelBindingDowngrade) => {
                record_failure(peer);
                return failure(reader, b"535 5.7.8 Authentication credentials invalid\r\n").await;
            }
            Err(_) => {
                return failure(reader, b"501 5.5.2 Invalid SCRAM client-first message\r\n").await;
            }
        };
    // A name SASLprep rejects matches no account; it goes through the same
    // fake exchange as an unknown user.
    let user = rmail_common::auth::normalize_login_name(&client_first.username).ok();
    if client_first.authzid.as_ref().is_some_and(|authzid| {
        user.is_none() || rmail_common::auth::normalize_login_name(authzid).ok() != user
    }) {
        record_failure(peer);
        return failure(
            reader,
            b"535 5.7.8 Authorization identity is not permitted\r\n",
        )
        .await;
    }
    let mailbox = match user.as_deref() {
        Some(user) => match rmail_common::auth::lookup_mailbox(db_path, user).await {
            Ok(mailbox) => mailbox,
            Err(error) => {
                rmail_common::structured_log!("error", "smtpd", "scram_mailbox_lookup_failed", { "peer": peer.map(|address| address.to_string()), "error": error.to_string() });
                return failure(reader, b"454 4.7.0 Temporary authentication failure\r\n").await;
            }
        },
        None => None,
    };
    // Unknown users and users without SCRAM credentials get a deterministic
    // fake salt and fail only at client-final, so the exchange does not
    // reveal which accounts exist (RFC 5802 section 9).
    let account = mailbox.and_then(|mailbox| {
        let verifier = mailbox.scram.clone()?;
        Some((mailbox, verifier))
    });
    let (salt, iterations) = match account.as_ref() {
        Some((mailbox, verifier)) => match rmail_common::auth::parse_scram_verifier(verifier) {
            Ok(parsed) => parsed,
            Err(error) => {
                rmail_common::structured_log!(
                    "error", "smtpd", "scram_verifier_parse_failed",
                    { "peer": peer.map(|address| address.to_string()), "mailbox": mailbox.address, "error": error.to_string() }
                );
                return failure(reader, b"454 4.7.0 Temporary authentication failure\r\n").await;
            }
        },
        None => rmail_common::auth::scram_fake_verifier(
            db_path.map(String::as_str),
            user.as_deref().unwrap_or(&client_first.username),
        ),
    };
    let nonce = format!(
        "{}{}",
        client_first.nonce,
        rmail_common::auth::generate_scram_nonce()
    );
    let server_first = format!("r={nonce},s={salt},i={iterations}");
    let challenge = format!("334 {}\r\n", BASE64_ENGINE.encode(server_first.as_bytes()));
    if write_reply(reader, challenge.as_bytes()).await.is_err() {
        return disconnected();
    }
    let final_wire = match read_response(reader).await {
        Ok(response) => response,
        Err(error) => return exchange_failure(reader, error).await,
    };
    let final_message = match decode_sasl_message(&final_wire) {
        Some(message) => message,
        None => return failure(reader, b"501 5.5.2 Invalid SCRAM client-final message\r\n").await,
    };
    let client_final = match rmail_common::auth::parse_scram_client_final(&final_message) {
        Some(final_message) => final_message,
        None => return failure(reader, b"501 5.5.2 Invalid SCRAM client-final message\r\n").await,
    };
    let binding_valid = rmail_common::auth::verify_scram_channel_binding(
        &client_first,
        channel_bindings,
        &client_final.channel_binding,
    )
    .is_ok();
    let Some((mailbox, verifier)) = account else {
        record_failure(peer);
        return failure(reader, b"535 5.7.8 Authentication credentials invalid\r\n").await;
    };
    if client_final.nonce != nonce || !binding_valid {
        record_failure(peer);
        return failure(reader, b"535 5.7.8 Authentication credentials invalid\r\n").await;
    }
    let auth_message = format!(
        "{},{},{}",
        client_first.bare, server_first, client_final.without_proof
    );
    let server_signature = match rmail_common::auth::verify_scram_proof(
        &verifier,
        &auth_message,
        &client_final.proof,
    ) {
        Ok(signature) => signature,
        Err(error) => {
            record_failure(peer);
            rmail_common::structured_log!(
                "error", "smtpd", "scram_proof_failed",
                { "peer": peer.map(|address| address.to_string()), "mailbox": mailbox.address, "error": error.to_string() }
            );
            return failure(reader, b"535 5.7.8 Authentication credentials invalid\r\n").await;
        }
    };
    let server_final =
        BASE64_ENGINE.encode(format!("v={}", BASE64_ENGINE.encode(server_signature)).as_bytes());
    if write_reply(reader, format!("235 2.7.0 {server_final}\r\n").as_bytes())
        .await
        .is_err()
    {
        return disconnected();
    }
    if let Some(peer) = peer {
        crate::reset_auth_failures(peer.ip());
    }
    Outcome {
        authenticated_user: Some(Access::to(&mailbox)),
        disconnected: false,
    }
}

fn decode_sasl_message(response: &str) -> Option<String> {
    if response == "=" {
        return Some(String::new());
    }
    String::from_utf8(BASE64_ENGINE.decode(response).ok()?).ok()
}

async fn run_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    exchange: &mut dyn PasswordSaslExchange,
    initial_response: Option<&str>,
) -> Result<rmail_common::auth::SaslCredentials, ExchangeError> {
    let mut progress = exchange
        .start(initial_response)
        .map_err(|_| ExchangeError::Invalid)?;
    loop {
        match progress {
            PasswordSaslProgress::Credentials(credentials) => return Ok(credentials),
            PasswordSaslProgress::Challenge(challenge) => {
                write_reply(reader, format!("334 {challenge}\r\n").as_bytes())
                    .await
                    .map_err(|_| ExchangeError::Disconnected)?;
                let response = read_response(reader).await?;
                progress = exchange
                    .receive(&response)
                    .map_err(|_| ExchangeError::Invalid)?;
            }
        }
    }
}

async fn read_response<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
) -> Result<String, ExchangeError> {
    let line = match timeout(
        AUTH_CONTINUATION_TIMEOUT,
        protocol::read_bounded_line(reader, protocol::MAX_AUTH_LINE_BYTES),
    )
    .await
    {
        Err(_) => return Err(ExchangeError::Timeout),
        Ok(Err(_)) | Ok(Ok(protocol::BoundedLine::Eof)) => {
            return Err(ExchangeError::Disconnected);
        }
        Ok(Ok(protocol::BoundedLine::TooLong(_))) => return Err(ExchangeError::TooLong),
        Ok(Ok(protocol::BoundedLine::Line(line))) => line,
    };
    let response = std::str::from_utf8(&line)
        .map_err(|_| ExchangeError::Invalid)?
        .trim_end_matches(['\r', '\n']);
    if response == "*" {
        Err(ExchangeError::Cancelled)
    } else {
        Ok(response.to_string())
    }
}

async fn write_reply<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    reply: &[u8],
) -> std::io::Result<()> {
    reader.get_mut().write_all(reply).await?;
    reader.get_mut().flush().await
}

async fn failure<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    reply: &[u8],
) -> Outcome {
    let disconnected = write_reply(reader, reply).await.is_err();
    Outcome {
        authenticated_user: None,
        disconnected,
    }
}

fn disconnected() -> Outcome {
    Outcome {
        authenticated_user: None,
        disconnected: true,
    }
}

async fn exchange_failure<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    error: ExchangeError,
) -> Outcome {
    match error {
        ExchangeError::Cancelled => failure(reader, b"501 5.7.0 Authentication canceled\r\n").await,
        ExchangeError::Disconnected => disconnected(),
        ExchangeError::Invalid => failure(reader, b"501 5.5.2 Invalid AUTH response\r\n").await,
        ExchangeError::Timeout => {
            failure(reader, b"454 4.7.0 Authentication exchange timed out\r\n").await
        }
        ExchangeError::TooLong => {
            failure(reader, b"500 5.5.2 AUTH response line too long\r\n").await
        }
    }
}

fn record_failure(peer: Option<SocketAddr>) {
    if let Some(peer) = peer {
        crate::record_auth_failure(peer.ip());
    }
}

enum ExchangeError {
    Cancelled,
    Disconnected,
    Invalid,
    Timeout,
    TooLong,
}
