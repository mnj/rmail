use std::path::Path;

use rmail_common::acl::Rights;
use rmail_common::imap_state::{Listed, MailboxRef};

use crate::{
    commands::search::compress_ids,
    mailbox::{self, SelectedMailbox},
    parser,
    response::{Response, Status, StatusLine},
};

pub(crate) struct Outcome {
    pub(crate) response: Response,
    /// Source messages MOVE removed and reported as expunged.
    pub(crate) removed_uids: Vec<u64>,
}

pub(crate) async fn handle(
    tag: &str,
    command_name: &str,
    raw_args: &str,
    mail_root: &str,
    db_path: Option<&str>,
    address: &str,
    selected: &SelectedMailbox,
    saved_uids: &[u64],
    uid_mode: bool,
    utf8_accept: bool,
    qresync_enabled: bool,
    message_limit: Option<usize>,
) -> Outcome {
    let move_messages = command_name.ends_with("MOVE");
    let request = match parser::parse_transfer_request(raw_args) {
        Ok(request) => request,
        Err(_) => return failure(bad(tag, format!("Invalid {command_name} arguments"))),
    };
    if move_messages && selected.read_only {
        return failure(Response::new().status(StatusLine::tagged(
            tag,
            Status::No,
            "Mailbox is read-only",
        )));
    }
    let destination = match mailbox::decode_wire_mailbox_name(&request.destination, utf8_accept) {
        Ok(destination) => destination,
        Err(_) => return failure(bad(tag, "Invalid mailbox name".to_string())),
    };
    let mut source_uids = resolve_uids(&request.message_set, selected, saved_uids, uid_mode);
    // RFC 9738 §3.1: COPY is atomic, so too large a set is refused; MOVE
    // moves the newest messages and the client repeats it for the rest.
    let limited = if move_messages {
        crate::commands::limit::truncate(&mut source_uids, message_limit)
    } else if let Some(code) = crate::commands::limit::exceeded(source_uids.len(), message_limit) {
        return failure(Response::new().status(
            StatusLine::tagged(tag, Status::No, "Too many messages for one COPY").with_code(code),
        ));
    } else {
        None
    };
    if source_uids.iter().any(|uid| selected.is_expunged(*uid)) {
        // COPY is all-or-nothing (RFC 3501 §6.4.7); a message expunged by
        // another session can no longer be copied (RFC 2180 §4.4.1).
        return failure(
            Response::new().status(
                StatusLine::tagged(
                    tag,
                    Status::No,
                    "Some of the requested messages no longer exist",
                )
                .with_code("EXPUNGEISSUED"),
            ),
        );
    }
    let root = mail_root.to_string();
    let db = db_path.map(str::to_string);
    let lookup_address = address.to_string();
    let lookup_name = destination.clone();
    let target = match tokio::task::spawn_blocking(move || {
        crate::shared::resolve(
            Path::new(&root),
            db.as_deref().map(Path::new),
            &lookup_address,
            &lookup_name,
        )
    })
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => return failure(storage_error(tag, command_name, error)),
        Err(error) => return failure(storage_error(tag, command_name, error.into())),
    };
    if !target.visible() || (target.is_shared() && target.mailbox_id.is_none()) {
        return failure(
            Response::new().status(
                StatusLine::tagged(tag, Status::No, "Destination mailbox does not exist")
                    .with_code("TRYCREATE"),
            ),
        );
    }
    if !target.rights.contains(Rights::INSERT)
        || (move_messages
            && !selected
                .rights
                .contains(Rights::DELETE_MESSAGES.union(Rights::EXPUNGE)))
    {
        return failure(
            Response::new().status(
                StatusLine::tagged(tag, Status::No, "Permission denied").with_code("NOPERM"),
            ),
        );
    }
    let root = mail_root.to_string();
    let source_domain = selected.domain.clone();
    let source_local = selected.local.clone();
    let source_mailbox = selected.mailbox.clone();
    let uidvalidity = Some(selected.uidvalidity);
    let task_target = target.clone();
    let transfer_uids = source_uids.clone();
    let mappings = match tokio::task::spawn_blocking(move || {
        let root = Path::new(&root);
        let same_account = task_target.domain == source_domain && task_target.local == source_local;
        if same_account && task_target.rights == Rights::ALL {
            rmail_common::imap_state::transfer_messages(
                root,
                &source_domain,
                &source_local,
                Listed {
                    mailbox: &source_mailbox,
                    uidvalidity,
                    uids: &transfer_uids,
                },
                &task_target.mailbox,
                move_messages,
            )
        } else {
            // Between accounts, or into a shared mailbox whose rights limit
            // the flags that may be set.
            let rights = task_target.rights;
            rmail_common::imap_state::transfer_messages_between_accounts(
                root,
                MailboxRef {
                    domain: &source_domain,
                    localpart: &source_local,
                    mailbox: &source_mailbox,
                },
                &transfer_uids,
                MailboxRef {
                    domain: &task_target.domain,
                    localpart: &task_target.local,
                    mailbox: &task_target.mailbox,
                },
                move_messages,
                |flag| crate::shared::permitted_flag(rights, flag),
            )
        }
    })
    .await
    {
        Ok(Ok(mappings)) => mappings,
        Ok(Err(error)) => return failure(storage_operation_error(tag, command_name, error)),
        Err(error) => return failure(storage_error(tag, command_name, error.into())),
    };
    let root = mail_root.to_string();
    let destination_summary = match tokio::task::spawn_blocking(move || {
        rmail_common::imap_state::folder_summary(
            Path::new(&root),
            &target.domain,
            &target.local,
            &target.mailbox,
        )
    })
    .await
    {
        Ok(Ok(Some(summary))) => Some(summary),
        Ok(Ok(None)) => {
            return failure(
                Response::new().status(
                    StatusLine::tagged(tag, Status::No, "Destination mailbox does not exist")
                        .with_code("TRYCREATE"),
                ),
            );
        }
        // The messages are there. After a NO the client would send them again.
        _ => None,
    };

    let mapped_source_uids = mappings.iter().map(|mapping| mapping.0).collect::<Vec<_>>();
    let destination_uids = mappings.iter().map(|mapping| mapping.1).collect::<Vec<_>>();
    let mut response = Response::new();
    if move_messages && qresync_enabled && !mapped_source_uids.is_empty() {
        // RFC 6851 §3.3 / RFC 7162 §3.2.10: VANISHED replaces EXPUNGE.
        let mut uids = mapped_source_uids.clone();
        uids.sort_unstable();
        response = response.data(format!("VANISHED {}", compress_ids(&uids)));
    } else if move_messages {
        let mut sequences = mapped_source_uids
            .iter()
            .filter_map(|uid| {
                selected
                    .msgs
                    .iter()
                    .position(|(candidate, _, _, _)| candidate == uid)
                    .map(|index| index + 1)
            })
            .collect::<Vec<_>>();
        sequences.sort_unstable_by(|left, right| right.cmp(left));
        for sequence in sequences {
            response = response.data(format!("{sequence} EXPUNGE"));
        }
    }
    let mut completion = StatusLine::tagged(tag, Status::Ok, format!("{command_name} completed"));
    if let Some(destination) = destination_summary
        && !mapped_source_uids.is_empty()
    {
        completion = completion.with_code(format!(
            "COPYUID {} {} {}",
            destination.folder.uidvalidity,
            compress_ids(&mapped_source_uids),
            compress_ids(&destination_uids)
        ));
    }
    let mut response = response.status(completion);
    if let Some(code) = limited {
        response = response.with_message_limit(code);
    }
    Outcome {
        response,
        removed_uids: if move_messages {
            mapped_source_uids
        } else {
            Vec::new()
        },
    }
}

fn resolve_uids(
    message_set: &str,
    selected: &SelectedMailbox,
    saved_uids: &[u64],
    uid_mode: bool,
) -> Vec<u64> {
    if message_set == "$" {
        return saved_uids
            .iter()
            .copied()
            .filter(|uid| selected.msgs.iter().any(|message| message.0 == *uid))
            .collect();
    }
    if uid_mode {
        parser::uids_from_set(message_set, &selected.msgs)
    } else {
        parser::seqs_from_set(message_set, selected.msgs.len())
            .into_iter()
            .filter_map(|sequence| selected.msgs.get(sequence.checked_sub(1)?))
            .map(|message| message.0)
            .collect()
    }
}

fn bad(tag: &str, text: String) -> Response {
    Response::new().status(StatusLine::tagged(tag, Status::Bad, text))
}

fn storage_error(tag: &str, command_name: &str, error: anyhow::Error) -> Response {
    let message = error.to_string();
    let mut line = StatusLine::tagged(tag, Status::No, format!("{command_name} failed: {message}"));
    if rmail_common::sqlite_pool::is_busy(&error) {
        line = line.with_code("UNAVAILABLE");
    } else if message.contains("does not exist") {
        line = line.with_code("TRYCREATE");
    }
    Response::new().status(line)
}

fn storage_operation_error(tag: &str, command_name: &str, error: anyhow::Error) -> Response {
    if error
        .downcast_ref::<rmail_common::imap_state::StorageQuotaExceeded>()
        .is_some()
    {
        return Response::new().status(
            StatusLine::tagged(
                tag,
                Status::No,
                format!("{command_name} exceeds storage quota"),
            )
            .with_code("OVERQUOTA"),
        );
    }
    storage_error(tag, command_name, error)
}

fn failure(response: Response) -> Outcome {
    Outcome {
        response,
        removed_uids: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_parser_supports_quoted_destinations_and_rejects_trailing_data() {
        assert_eq!(
            parser::parse_transfer_request("1:3 \"Archive 2026\"").unwrap(),
            parser::TransferRequest {
                message_set: "1:3".to_string(),
                destination: "Archive 2026".to_string(),
            }
        );
        assert!(parser::parse_transfer_request("1 Archive trailing").is_err());
    }

    #[tokio::test]
    async fn move_emits_descending_expunges_and_copyuid() {
        let temp = tempfile::tempdir().unwrap();
        for subject in ["one", "two"] {
            rmail_common::imap_state::append_message(
                temp.path(),
                "example.test",
                "user",
                "INBOX",
                format!("Subject: {subject}\r\n\r\nbody").as_bytes(),
                Vec::new(),
            )
            .unwrap();
        }
        let selected = mailbox::load_selected_mailbox(
            temp.path().to_str().unwrap(),
            "user@example.test",
            "INBOX",
        )
        .await
        .unwrap();
        let outcome = handle(
            "A1",
            "MOVE",
            "1:2 Archive",
            temp.path().to_str().unwrap(),
            None,
            "user@example.test",
            &selected,
            &[],
            false,
            false,
            false,
            None,
        )
        .await;
        let response = outcome.response.encode();
        assert!(response.starts_with("* 2 EXPUNGE\r\n* 1 EXPUNGE\r\n"));
        assert!(response.contains("A1 OK [COPYUID "));
        assert!(response.ends_with(" MOVE completed\r\n"));
        assert_eq!(outcome.removed_uids.len(), 2);
        assert!(
            rmail_common::imap_state::load_folder(temp.path(), "example.test", "user", "INBOX")
                .unwrap()
                .1
                .is_empty()
        );
    }
}
