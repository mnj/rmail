//! REPLACE and UID REPLACE (RFC 8508).
//!
//! The new message is read like an APPEND (synchronizing, LITERAL+/LITERAL-
//! and `literal8` data, UTF8 and CATENATE) into a staging file; storage then
//! publishes it in the target mailbox and expunges the old message from the
//! selected mailbox in one index transaction, so either both happen or
//! neither does. The session reports the result like MOVE: an untagged
//! `OK [APPENDUID]`, `EXISTS` when the target is the selected mailbox, then
//! `EXPUNGE` (or `VANISHED` with QRESYNC) for the old message.

use std::path::Path;

use anyhow::Result;
use rmail_common::acl::Rights;

use super::append::{
    LiteralStreamError, bounded_internal_date, catenate_error_response, create_append_stage,
    read_append_continuation, split_catenate_args, stream_catenate_parts, stream_literal_to_stage,
    write_response,
};
use crate::{
    ImapReader,
    mailbox::{self, SelectedMailbox},
    parser,
    response::{Response, Status, StatusLine},
};

pub(crate) enum Outcome {
    /// The command failed and its tagged response was sent.
    Failed,
    /// The new message is stored; the caller reports the rest.
    Replaced(Replaced),
}

pub(crate) struct Replaced {
    pub(crate) uidvalidity: u64,
    pub(crate) uid: u64,
    /// UID of the replaced message, if it was still there to expunge.
    pub(crate) expunged_uid: Option<u64>,
    /// The target mailbox is the selected mailbox.
    pub(crate) target_is_selected: bool,
}

pub(crate) struct Context<'a> {
    pub(crate) mail_root: &'a str,
    pub(crate) db_path: Option<&'a str>,
    pub(crate) address: &'a str,
    pub(crate) selected: &'a SelectedMailbox,
    pub(crate) uid_mode: bool,
    pub(crate) utf8_accept: bool,
}

/// The new message's arguments: either one literal or CATENATE parts.
enum Payload {
    Literal(parser::AppendRequest),
    Catenate(parser::AppendRequest, String),
}

impl Payload {
    fn request(&self) -> &parser::AppendRequest {
        match self {
            Self::Literal(request) | Self::Catenate(request, _) => request,
        }
    }
}

pub(crate) async fn handle(
    reader: &mut ImapReader,
    tag: &str,
    name: &str,
    raw_args: &str,
    context: Context<'_>,
) -> Result<Outcome> {
    let raw_args = raw_args.trim();
    let (message_id, append_args) = raw_args
        .split_once(|character: char| character.is_ascii_whitespace())
        .map(|(id, rest)| (id, rest.trim_start()))
        .unwrap_or((raw_args, ""));

    let payload = match split_catenate_args(append_args) {
        Some((prefix, parts)) => match parser::parse_append_args(&format!("{prefix} {{0+}}")) {
            Ok(request) if !request.utf8 => Payload::Catenate(request, parts.to_string()),
            _ => return reject(reader, bad(tag, "Invalid CATENATE arguments")).await,
        },
        None => match parser::parse_append_args(append_args) {
            Ok(request) => Payload::Literal(request),
            Err(parser::ParseError::InvalidDateTime) => {
                return reject(reader, bad(tag, &format!("Invalid {name} internal date"))).await;
            }
            Err(_) => {
                return reject(reader, bad(tag, &format!("Invalid {name} arguments"))).await;
            }
        },
    };
    let request = payload.request();

    if let Payload::Literal(request) = &payload
        && request.literal_len > rmail_common::message_size::max_stored_bytes()
    {
        write_response(
            reader,
            Response::new().status(
                StatusLine::tagged(tag, Status::No, format!("{name} literal too large"))
                    .with_code("TOOBIG"),
            ),
        )
        .await?;
        return Ok(Outcome::Failed);
    }
    if request.utf8 && !context.utf8_accept {
        return reject(reader, bad(tag, "UTF8=ACCEPT is not enabled")).await;
    }
    let Some(source_uid) = resolve_message(message_id, context.selected, context.uid_mode) else {
        let response = if !valid_message_id(message_id) {
            bad(tag, &format!("Invalid {name} arguments"))
        } else if context.uid_mode {
            Response::new().status(StatusLine::tagged(
                tag,
                Status::No,
                "No such message to replace",
            ))
        } else {
            bad(tag, "Invalid message sequence number")
        };
        return reject(reader, response).await;
    };
    if context.selected.read_only {
        return reject(
            reader,
            Response::new().status(
                StatusLine::tagged(tag, Status::No, "Mailbox is read-only").with_code("READ-ONLY"),
            ),
        )
        .await;
    }
    if context.selected.is_expunged(source_uid) {
        return reject(
            reader,
            Response::new().status(
                StatusLine::tagged(tag, Status::No, "The message to replace no longer exists")
                    .with_code("EXPUNGEISSUED"),
            ),
        )
        .await;
    }
    let target = match mailbox::decode_wire_mailbox_name(&request.mailbox, context.utf8_accept) {
        Ok(target) => target,
        Err(_) => return reject(reader, bad(tag, "Invalid mailbox name")).await,
    };
    // CATENATE URLs name the user's own messages.
    let (local, domain) = match mailbox::address_parts(context.address) {
        Ok(parts) => parts,
        Err(error) => return reject(reader, unavailable(tag, name, error)).await,
    };
    let destination = match resolve_target(&context, &target).await {
        Ok(Some(destination)) => destination,
        Ok(None) => return reject(reader, missing_mailbox(tag)).await,
        Err(error) => return reject(reader, unavailable(tag, name, error)).await,
    };
    let selected = context.selected;
    if destination.domain != selected.domain || destination.local != selected.local {
        let response = Response::new().status(
            StatusLine::tagged(tag, Status::No, "Cannot replace into another account")
                .with_code("CANNOT"),
        );
        return reject(reader, response).await;
    }
    if !destination.rights.contains(Rights::INSERT)
        || !selected
            .rights
            .contains(Rights::DELETE_MESSAGES.union(Rights::EXPUNGE))
    {
        let response = Response::new()
            .status(StatusLine::tagged(tag, Status::No, "Permission denied").with_code("NOPERM"));
        return reject(reader, response).await;
    }

    // Read the new message into a staging file.
    let staged_path =
        create_append_stage(context.mail_root, &selected.domain, &selected.local).await?;
    let request = match payload {
        Payload::Literal(request) => {
            reader.invite_literal().await?;
            if let Err(error) =
                stream_literal_to_stage(reader, &staged_path, request.literal_len, request.utf8)
                    .await
            {
                let _ = tokio::fs::remove_file(&staged_path).await;
                let response = match error {
                    LiteralStreamError::InvalidUtf8 => Response::new().status(
                        StatusLine::tagged(tag, Status::No, "Invalid UTF-8 message")
                            .with_code("UTF8"),
                    ),
                    LiteralStreamError::Io(error) => {
                        unavailable(tag, name, format!("Error reading literal: {error}"))
                    }
                };
                write_response(reader, response).await?;
                return Ok(Outcome::Failed);
            }
            // REPLACE takes exactly one message (no MULTIAPPEND).
            if !matches!(
                read_append_continuation(reader, request.utf8).await,
                Ok(None)
            ) {
                let _ = tokio::fs::remove_file(&staged_path).await;
                write_response(reader, bad(tag, &format!("Invalid {name} arguments"))).await?;
                return Ok(Outcome::Failed);
            }
            request
        }
        Payload::Catenate(request, parts) => {
            match stream_catenate_parts(
                reader,
                &parts,
                &staged_path,
                context.mail_root,
                &domain,
                &local,
                Some(context.selected.name.as_str()),
            )
            .await
            {
                Ok(tail) if tail.is_empty() => request,
                Ok(_) => {
                    let _ = tokio::fs::remove_file(&staged_path).await;
                    write_response(reader, bad(tag, &format!("Invalid {name} arguments"))).await?;
                    return Ok(Outcome::Failed);
                }
                Err(error) => {
                    let _ = tokio::fs::remove_file(&staged_path).await;
                    write_response(reader, catenate_error_response(tag, error)).await?;
                    return Ok(Outcome::Failed);
                }
            }
        }
    };

    let root = context.mail_root.to_string();
    let source = context.selected.mailbox.clone();
    let target_for_task = destination.mailbox.clone();
    let target_is_selected = same_mailbox(&destination.mailbox, &selected.mailbox);
    let cleanup_path = staged_path.clone();
    let mut flags = request.flags;
    flags.retain(|flag| crate::shared::permitted_flag(destination.rights, flag));
    let staged = rmail_common::imap_state::StagedAppend {
        path: staged_path,
        flags,
        internal_date: bounded_internal_date(request.internal_date),
    };
    let (storage_domain, storage_local) = (selected.domain.clone(), selected.local.clone());
    let result = tokio::task::spawn_blocking(move || {
        rmail_common::imap_state::replace_message(
            Path::new(&root),
            &storage_domain,
            &storage_local,
            &source,
            source_uid,
            &target_for_task,
            staged,
        )
    })
    .await;
    let _ = tokio::fs::remove_file(&cleanup_path).await;
    let error = match result {
        Ok(Ok(outcome)) => {
            return Ok(Outcome::Replaced(Replaced {
                uidvalidity: outcome.uidvalidity,
                uid: outcome.uid,
                expunged_uid: outcome.expunged.then_some(source_uid),
                target_is_selected,
            }));
        }
        Ok(Err(error)) => error,
        Err(error) => anyhow::Error::from(error),
    };
    let response = if error
        .downcast_ref::<rmail_common::imap_state::StorageQuotaExceeded>()
        .is_some()
    {
        Response::new().status(
            StatusLine::tagged(tag, Status::No, format!("{name} exceeds storage quota"))
                .with_code("OVERQUOTA"),
        )
    } else if error.to_string().contains("does not exist") {
        missing_mailbox(tag)
    } else {
        unavailable(tag, name, error)
    };
    write_response(reader, response).await?;
    Ok(Outcome::Failed)
}

/// The UID of the message a REPLACE names, if it is in the selected view.
fn resolve_message(message_id: &str, selected: &SelectedMailbox, uid_mode: bool) -> Option<u64> {
    if !valid_message_id(message_id) {
        return None;
    }
    if uid_mode {
        let uid = if message_id == "*" {
            selected.highest_uid()
        } else {
            message_id.parse().ok()?
        };
        selected
            .msgs
            .iter()
            .any(|message| message.0 == uid)
            .then_some(uid)
    } else {
        let sequence = if message_id == "*" {
            selected.msgs.len()
        } else {
            message_id.parse().ok()?
        };
        selected
            .msgs
            .get(sequence.checked_sub(1)?)
            .map(|message| message.0)
    }
}

/// `seq-number` (RFC 3501): a non-zero 32-bit number or `*`.
fn valid_message_id(message_id: &str) -> bool {
    message_id == "*"
        || (message_id.bytes().all(|byte| byte.is_ascii_digit())
            && !message_id.starts_with('0')
            && message_id
                .parse::<u64>()
                .is_ok_and(|value| (1..=u64::from(u32::MAX)).contains(&value)))
}

fn same_mailbox(left: &str, right: &str) -> bool {
    left == right || (left.eq_ignore_ascii_case("INBOX") && right.eq_ignore_ascii_case("INBOX"))
}

/// The REPLACE target, or `None` when it does not exist or is hidden.
async fn resolve_target(
    context: &Context<'_>,
    name: &str,
) -> Result<Option<crate::shared::Target>> {
    let root = context.mail_root.to_string();
    let db = context.db_path.map(str::to_string);
    let address = context.address.to_string();
    let name = name.to_string();
    tokio::task::spawn_blocking(move || {
        let root = Path::new(&root);
        let target = crate::shared::resolve(root, db.as_deref().map(Path::new), &address, &name)?;
        let exists = if target.is_shared() {
            target.mailbox_id.is_some() && target.visible()
        } else {
            rmail_common::imap_state::folder_exists(
                root,
                &target.domain,
                &target.local,
                &target.mailbox,
            )?
        };
        Ok(exists.then_some(target))
    })
    .await?
}

/// Send a failure; what was announced of the new message is dropped.
async fn reject(reader: &mut ImapReader, response: Response) -> Result<Outcome> {
    write_response(reader, response).await?;
    Ok(Outcome::Failed)
}

fn bad(tag: &str, text: &str) -> Response {
    Response::new().status(StatusLine::tagged(tag, Status::Bad, text))
}

fn missing_mailbox(tag: &str) -> Response {
    Response::new().status(
        StatusLine::tagged(tag, Status::No, "Mailbox does not exist").with_code("TRYCREATE"),
    )
}

fn unavailable(tag: &str, name: &str, error: impl std::fmt::Display) -> Response {
    Response::new().status(
        StatusLine::tagged(tag, Status::No, format!("{name} failed: {error}"))
            .with_code("UNAVAILABLE"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_ids_follow_seq_number_syntax() {
        for valid in ["1", "42", "*", "4294967295"] {
            assert!(valid_message_id(valid), "{valid}");
        }
        for invalid in ["", "0", "01", "1:2", "1,2", "$", "-1", "4294967296", "x"] {
            assert!(!valid_message_id(invalid), "{invalid}");
        }
    }

    #[test]
    fn same_mailbox_treats_inbox_case_insensitively() {
        assert!(same_mailbox("inbox", "INBOX"));
        assert!(same_mailbox("Drafts", "Drafts"));
        assert!(!same_mailbox("drafts", "Drafts"));
    }
}
