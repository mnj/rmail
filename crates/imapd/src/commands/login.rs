use std::net::SocketAddr;

use rmail_common::access::Access;

use crate::{
    auth::{self, PasswordAuthResult},
    parser,
    response::{Response, Status, StatusLine},
};

pub(crate) struct Outcome {
    pub(crate) response: Response,
    pub(crate) access: Option<Access>,
}

pub(crate) async fn handle(
    tag: &str,
    raw_args: &str,
    db_path: Option<&String>,
    peer: Option<SocketAddr>,
    authenticated_capabilities: &str,
) -> Outcome {
    if let Some(remaining) = peer.and_then(|peer| auth::auth_block_remaining(peer.ip())) {
        return failure(
            tag,
            Status::No,
            format!(
                "Too many failed auth attempts; try again in {}s",
                remaining.as_secs()
            ),
            None,
        );
    }
    let (user, password) = match parser::parse_login_args(raw_args) {
        Ok(credentials) => credentials,
        Err(error) => {
            return failure(
                tag,
                Status::Bad,
                format!("Invalid LOGIN arguments: {error:?}"),
                None,
            );
        }
    };

    rmail_common::structured_log!(
        "info", "imapd", "login_attempted",
        { "peer": peer.map(|address| address.to_string()), "user": user, "credential_bytes": password.len() }
    );
    match auth::verify_password(db_path, &user, &password).await {
        PasswordAuthResult::Success(mailbox) => {
            if let Some(peer) = peer {
                auth::reset_auth_failures(peer.ip());
            }
            let address = mailbox.address.to_ascii_lowercase();
            rmail_common::structured_log!("info", "imapd", "login_succeeded", { "peer": peer.map(|address| address.to_string()), "mailbox": address });
            Outcome {
                response: Response::new().status(
                    StatusLine::tagged(tag, Status::Ok, "LOGIN completed")
                        .with_code(format!("CAPABILITY {authenticated_capabilities}")),
                ),
                access: Some(Access::to(&mailbox)),
            }
        }
        PasswordAuthResult::Rejected => {
            record_failure(peer);
            failure(
                tag,
                Status::No,
                "Authentication failed",
                Some("AUTHENTICATIONFAILED"),
            )
        }
        PasswordAuthResult::Unavailable { mailbox, message } => {
            // Not the client's failure: an outage must not lock it out.
            rmail_common::structured_log!(
                "error", "imapd", "login_verification_failed",
                {
                    "peer": peer.map(|address| address.to_string()),
                    "mailbox": mailbox.as_ref().map(|mailbox| mailbox.address.as_str()),
                    "error": message
                }
            );
            failure(tag, Status::No, "Authentication error", Some("UNAVAILABLE"))
        }
    }
}

fn record_failure(peer: Option<SocketAddr>) {
    if let Some(peer) = peer {
        auth::record_auth_failure(peer.ip());
    }
}

fn failure(tag: &str, status: Status, text: impl Into<String>, code: Option<&str>) -> Outcome {
    let mut line = StatusLine::tagged(tag, status, text);
    if let Some(code) = code {
        line = line.with_code(code);
    }
    Outcome {
        response: Response::new().status(line),
        access: None,
    }
}
