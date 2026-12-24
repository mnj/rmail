//! What webmail, JMAP and ActiveSync share when a message goes out: the
//! wire copy without Bcc, the copy in Sent, and the mark on the message it
//! answers. Everything works on the message's bytes, which need not be
//! UTF-8.
//!
//! Once the submission service has accepted a message, nothing that fails
//! afterwards may look like a failure to send: the client would send it
//! again.

use std::path::Path;

use rmail_common::{classifier_store, draft_protection, imap_state};

/// Where the header section ends: the end of its last line.
fn head_end(message: &[u8]) -> usize {
    let mut at = 0;
    for line in message.split_inclusive(|byte| *byte == b'\n') {
        if matches!(line, b"\r\n" | b"\n") {
            return at;
        }
        at += line.len();
    }
    message.len()
}

/// The header fields of a message or part, each with its folded lines, and
/// the rest from the empty line on.
pub(crate) fn fields(message: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let (head, rest) = message.split_at(head_end(message));
    let mut fields = Vec::new();
    let mut start = 0;
    let mut at = 0;
    for line in head.split_inclusive(|byte| *byte == b'\n') {
        if at > start && !matches!(line.first(), Some(b' ' | b'\t')) {
            fields.push(&head[start..at]);
            start = at;
        }
        at += line.len();
    }
    if at > start {
        fields.push(&head[start..at]);
    }
    (fields, rest)
}

/// Whether a header field is called `name` (in any case).
pub(crate) fn is_field(field: &[u8], name: &str) -> bool {
    field
        .iter()
        .position(|byte| *byte == b':')
        .is_some_and(|colon| {
            field[..colon]
                .trim_ascii()
                .eq_ignore_ascii_case(name.as_bytes())
        })
}

/// The message without the fields that are for its author alone: Bcc (also
/// that of a resent message), and how a draft is to be protected.
pub(crate) fn without_private(message: &[u8]) -> Vec<u8> {
    let (fields, rest) = fields(message);
    let mut out = Vec::with_capacity(message.len());
    for field in fields {
        if !["Bcc", "Resent-Bcc", draft_protection::HEADER]
            .iter()
            .any(|private| is_field(field, private))
        {
            out.extend_from_slice(field);
        }
    }
    out.extend_from_slice(rest);
    out
}

/// The message with every line ending in CRLF.
pub(crate) fn with_crlf(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + message.len() / 40);
    let mut previous = 0;
    for byte in message {
        if *byte == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(*byte);
        previous = *byte;
    }
    out
}

/// The account's folder with special-use `attribute`, else one named
/// `fallback`, created when missing.
pub(crate) fn special_folder(
    root: &Path,
    domain: &str,
    local: &str,
    attribute: &str,
    fallback: &str,
) -> anyhow::Result<String> {
    let folders = imap_state::list_folders(root, domain, local)?;
    if let Some(folder) = folders
        .iter()
        .find(|f| f.special_use.as_deref() == Some(attribute))
        .or_else(|| {
            folders
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(fallback))
        })
    {
        return Ok(folder.name.clone());
    }
    imap_state::create_folder_with_special_use(root, domain, local, fallback, Some(attribute))?;
    Ok(fallback.to_string())
}

/// Keep a sent message in the account's Sent folder. The message is out by
/// then, so callers report a failure (a full disk, say) as a missing copy
/// and not as a failure to send.
pub(crate) fn keep_copy(
    root: &Path,
    domain: &str,
    local: &str,
    message: &[u8],
) -> anyhow::Result<()> {
    let sent = special_folder(root, domain, local, "\\Sent", "Sent")?;
    imap_state::append_message(
        root,
        domain,
        local,
        &sent,
        message,
        vec!["\\Seen".to_string()],
    )?;
    Ok(())
}

/// Mark the message a sent one answers or forwards, on top of the flags it
/// has by now: sending takes a while, and another client may have changed
/// them.
pub(crate) fn mark_source(
    root: &Path,
    domain: &str,
    local: &str,
    folder: &str,
    uid: u64,
    forwarded: bool,
) -> anyhow::Result<()> {
    let flag = if forwarded {
        "$Forwarded"
    } else {
        "\\Answered"
    };
    classifier_store::set_keyword(root, domain, local, folder, uid, flag, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcc_goes_and_every_other_byte_stays() {
        // Latin-1 in the header and the body, and a folded Bcc.
        let message = b"From: a@x.test\r\nSubject: K\xF8b\r\nBCC: one@x.test,\r\n two@x.test\r\nX-Bcc: kept\r\n\r\nBcc: in the text \xE6\xF8\xE5\x00\r\n\r\nend";
        assert_eq!(
            without_private(message),
            b"From: a@x.test\r\nSubject: K\xF8b\r\nX-Bcc: kept\r\n\r\nBcc: in the text \xE6\xF8\xE5\x00\r\n\r\nend"
        );
        assert_eq!(without_private(b"Bcc: a@x.test\n\nhi\n"), b"\nhi\n");
        assert_eq!(without_private(b"To: a\nBcc: b"), b"To: a\n");
        assert_eq!(without_private(b""), b"");
        // How a draft is to be protected is nobody else's business either.
        assert_eq!(
            without_private(b"x-rmail-draft-PROTECTION : encrypt;\r\n pgp\r\nTo: b\r\n\r\nX-Rmail-Draft-Protection: x"),
            b"To: b\r\n\r\nX-Rmail-Draft-Protection: x"
        );
        // Without headers, and mixed line ends.
        assert_eq!(without_private(b"\r\nBcc: x\r\n"), b"\r\nBcc: x\r\n");
        assert_eq!(without_private(b"Bcc : a\r\nTo: b\n\r\nx"), b"To: b\n\r\nx");
    }

    #[test]
    fn line_ends_become_crlf_once() {
        assert_eq!(with_crlf(b"a\nb\r\nc\xFF\n\n"), b"a\r\nb\r\nc\xFF\r\n\r\n");
    }
}
