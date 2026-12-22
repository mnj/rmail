//! The largest message this server takes, in every way a message can come
//! in: SMTP, submission, LMTP, IMAP APPEND, webmail, JMAP and ActiveSync.
//!
//! One setting (`security.max_message_bytes`) covers them all, so a message
//! webmail lets someone write is one the submission service accepts, and a
//! message that arrived can be copied to another folder.

use std::sync::atomic::{AtomicUsize, Ordering};

const MIB: usize = 1024 * 1024;

/// 25 MiB of attachments, the size people know from the large mailbox
/// providers. Base64 makes 4 bytes of 3 and adds a line break after every
/// 76, which comes to 34.2 MiB; the rest is for the text and the headers.
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 35 * MIB;

/// Room left for text and headers next to the attachments.
const TEXT_ROOM: usize = 512 * 1024;

static MAX_MESSAGE_BYTES: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_MESSAGE_BYTES);

/// Set at startup from the settings.
pub fn set_max_message_bytes(bytes: usize) {
    MAX_MESSAGE_BYTES.store(bytes, Ordering::Relaxed);
}

/// The largest message, as it is on the wire and in the mailbox.
pub fn max_message_bytes() -> usize {
    MAX_MESSAGE_BYTES.load(Ordering::Relaxed)
}

/// The largest message as stored: delivery adds headers (trace, scanner
/// results), and what was delivered must still fit the scanner and an IMAP
/// client moving it between accounts.
pub fn max_stored_bytes() -> usize {
    stored_bytes(max_message_bytes())
}

pub fn stored_bytes(message: usize) -> usize {
    message.saturating_add(64 * 1024)
}

/// What the attachments of a message may add up to before encoding.
pub fn max_attachment_bytes() -> usize {
    attachment_bytes(max_message_bytes())
}

fn attachment_bytes(message: usize) -> usize {
    // 57 bytes become a line of 76 characters and a line break.
    message.saturating_sub(TEXT_ROOM) / 78 * 57
}

/// `bytes` for a person to read: `35 MB`.
pub fn megabytes(bytes: usize) -> String {
    format!("{} MB", bytes / MIB)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_carries_25_mib_of_attachments() {
        assert!(attachment_bytes(DEFAULT_MAX_MESSAGE_BYTES) >= 25 * MIB);
        assert_eq!(attachment_bytes(0), 0);
        let encoded = |raw: usize| raw.div_ceil(57) * 78;
        let largest = attachment_bytes(DEFAULT_MAX_MESSAGE_BYTES);
        assert!(encoded(largest) + TEXT_ROOM <= DEFAULT_MAX_MESSAGE_BYTES);
        assert_eq!(megabytes(DEFAULT_MAX_MESSAGE_BYTES), "35 MB");
    }
}
