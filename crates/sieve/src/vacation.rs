//! Vacation auto-reply rules (RFC 5230) and reply construction.

use std::collections::HashSet;

use rmail_common::jmap::{address, mime};

use crate::ast::Vacation;
use crate::message::{Message, header_text, parse_addresses, split_address};

const MAX_SUBJECT_CHARS: usize = 400;

impl Vacation {
    /// Key for "already replied to this sender" tracking: the handle if given,
    /// otherwise derived from the reply content.
    pub fn dedupe_key(&self) -> String {
        match &self.handle {
            Some(handle) => handle.clone(),
            None => Self::key(self.subject.as_deref(), self.mime, &self.reason),
        }
    }

    /// The key of a reply without a handle.
    pub(crate) fn key(subject: Option<&str>, mime: bool, reason: &str) -> String {
        format!("{}\n{mime}\n{reason}", subject.unwrap_or(""))
    }

    /// The address to reply to, or `None` when RFC 5230 section 4.6 and 4.5
    /// say not to reply: null or system senders, lists and bulk mail,
    /// automatic messages, or mail not addressed to the user.
    pub fn reply_target(&self, msg: &Message<'_>) -> Option<String> {
        let sender = msg.envelope_from.trim();
        if sender.is_empty() || !sender.contains('@') {
            return None;
        }
        let local = split_address(sender).0.to_ascii_lowercase();
        let system_sender = matches!(
            local.as_str(),
            "mailer-daemon" | "postmaster" | "majordomo" | "listserv" | "root" | "nobody"
        ) || local.starts_with("owner-")
            || local.starts_with("bounce")
            || ["-request", "-relay", "-owner", "-bounce", "-bounces"]
                .iter()
                .any(|suffix| local.ends_with(suffix));
        if system_sender {
            return None;
        }
        if msg
            .first_header("auto-submitted")
            .is_some_and(|v| !v.trim().eq_ignore_ascii_case("no"))
        {
            return None;
        }
        if msg.first_header("precedence").is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "bulk" | "list" | "junk"
            )
        }) {
            return None;
        }
        if ["list-id", "list-unsubscribe", "list-post"]
            .iter()
            .any(|h| msg.has_header(h))
        {
            return None;
        }
        if msg
            .first_header("x-spam-flag")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
        {
            return None;
        }
        // Only reply when one of the user's addresses is a direct recipient.
        let mine: HashSet<String> = std::iter::once(msg.envelope_to.clone())
            .chain(self.addresses.iter().cloned())
            .map(|a| a.to_ascii_lowercase())
            .collect();
        let direct = ["to", "cc"]
            .iter()
            .flat_map(|h| msg.header_values(h))
            .flat_map(parse_addresses)
            .any(|a| mine.contains(&a.to_ascii_lowercase()));
        direct.then(|| sender.to_string())
    }

    /// The reply message. `my_address` is the From unless `:from` is set;
    /// `date` and `message_id` are supplied by the caller.
    pub fn build_reply(
        &self,
        msg: &Message<'_>,
        my_address: &str,
        to: &str,
        date: &str,
        message_id: &str,
    ) -> Vec<u8> {
        let clean = |s: &str| s.replace(['\r', '\n'], " ");
        let subject: String = match &self.subject {
            Some(subject) => subject.clone(),
            None => format!(
                "Auto: {}",
                header_text(msg.shown_header("subject").unwrap_or(""))
            ),
        }
        .chars()
        .take(MAX_SUBJECT_CHARS)
        .collect();
        // Encoded words go on lines of their own.
        let subject = mime::encode_text(&subject).replace("?= =?", "?=\r\n =?");
        let from = match self.from.as_deref() {
            None => my_address.to_string(),
            Some(from) if from.is_ascii() => clean(from),
            Some(from) => address::parse(from)
                .first()
                .map_or_else(|| clean(from), |from| clean(&address::format(from))),
        };
        let mut out = format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: {}\r\n",
            from,
            clean(to),
            subject,
            clean(date),
            clean(message_id)
        );
        // Longer ones are no message IDs, and would only be sent back.
        if let Some(original) = msg.shown_header("message-id").filter(|id| id.len() < 900) {
            out.push_str(&format!(
                "In-Reply-To: {}\r\nReferences: {}\r\n",
                clean(original),
                clean(original)
            ));
        }
        out.push_str("Auto-Submitted: auto-replied\r\nPrecedence: bulk\r\nMIME-Version: 1.0\r\n");
        let reason = self.reason.replace("\r\n", "\n").replace('\n', "\r\n");
        if self.mime {
            // The reason already carries its own MIME headers and body.
            out.push_str(&reason);
        } else {
            out.push_str("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
            out.push_str(&reason);
            if !reason.ends_with("\r\n") {
                out.push_str("\r\n");
            }
        }
        out.into_bytes()
    }
}
