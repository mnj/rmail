//! Mail a recipient's Sieve script refuses (`reject` and `ereject`, RFC 5429).
//!
//! A message has one reply however many recipients it has, so a refusal can
//! be the reply only when nobody accepted the message. Otherwise the sender
//! is told in a report, but only one that authenticated: anyone can write any
//! address into MAIL FROM, and a report to it would be backscatter. What can
//! be told to nobody stays in the recipient's inbox, so no mail is lost
//! without a word.

use std::path::Path;
use std::time::Instant;

use bytes::Bytes;
use rmail_common::outbound::{DsnOptions, QueueOptions, new_message_id};
use rmail_common::tracking::new_tracking_id;
use rmail_common::{relay_form, trace_headers};

use super::delivery::{DeliveryReport, TEMPORARY_FAILURE};
use super::history::record_linked;
use super::{Session, session_log};
use crate::dsn::dsn_header_value;

/// Bytes of a reply line, code and line end included (RFC 5321 section
/// 4.5.3.1.5), and lines of a reply.
const MAX_REPLY_LINE: usize = 512;
const MAX_REPLY_LINES: usize = 20;
/// Bytes of the reason in a report.
const MAX_REPORT_REASON: usize = 16 * 1024;

/// One recipient's refusal.
pub(super) struct Refusal {
    pub rcpt: String,
    pub reason: String,
    /// `ereject`, whose report is a delivery status notification; `reject`
    /// sends a message disposition notification.
    pub extended: bool,
}

/// The reply that carries `reason`. Text a client without SMTPUTF8 could not
/// read is replaced.
fn reply(reason: &str, utf8: bool) -> String {
    let reason = if reason.is_ascii() || utf8 {
        reason
    } else {
        ""
    };
    let room = MAX_REPLY_LINE - "550-5.7.1 \r\n".len();
    let mut lines: Vec<String> = Vec::new();
    for line in reason.trim().lines() {
        let mut current = String::new();
        for c in line.chars() {
            if current.len() + c.len_utf8() > room {
                lines.push(std::mem::take(&mut current));
            }
            current.push(if c.is_control() { ' ' } else { c });
            if lines.len() >= MAX_REPLY_LINES {
                break;
            }
        }
        lines.push(current);
        if lines.len() >= MAX_REPLY_LINES {
            break;
        }
    }
    lines.truncate(MAX_REPLY_LINES);
    if lines.is_empty() {
        lines.push("The recipient refuses this message".to_string());
    }
    let last = lines.len() - 1;
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let separator = if index == last { ' ' } else { '-' };
            format!("550{separator}5.7.1 {line}\r\n")
        })
        .collect()
}

impl Session {
    /// The reply for the first of `targets` that refused.
    pub(super) fn refusal_reply(&self, report: &DeliveryReport, targets: &[String]) -> String {
        let reason = report
            .refusals
            .iter()
            .find(|refusal| targets.contains(&refusal.rcpt))
            .map_or("", |refusal| refusal.reason.as_str());
        reply(reason, self.tx.smtp_utf8)
    }

    /// Deal with the refusals of a message that others accepted. Refusals
    /// left in the report are for the reply to carry.
    pub(super) async fn settle_refusals(
        &self,
        mail_root: &Path,
        data: &Bytes,
        stored: &Bytes,
        report: &mut DeliveryReport,
    ) {
        // LMTP has a reply for each recipient.
        if self.service == crate::SmtpService::Lmtp || !report.any_accepted() {
            return;
        }
        for refusal in std::mem::take(&mut report.refusals) {
            let rcpt = &refusal.rcpt;
            if self.report_refusal(mail_root, &refusal, data).await {
                continue;
            }
            session_log!(self, "warn", "sieve_reject_kept", { "message_id": self.message_id, "rcpt": rcpt, "reason": "others accepted the message and the sender cannot be told" });
            let Some((local, domain)) = rcpt.split_once('@') else {
                continue;
            };
            let quota = self.local_mailbox(rcpt).await.and_then(|m| m.quota_bytes);
            // From here on it is a delivery like others, which may fail.
            report.failed(rcpt, TEMPORARY_FAILURE);
            let started = Instant::now();
            let result = self
                .sieve_store(
                    mail_root,
                    domain,
                    local,
                    quota,
                    "INBOX",
                    stored,
                    Vec::new(),
                    report,
                )
                .await;
            self.finish_local(
                mail_root,
                rcpt,
                "INBOX",
                result,
                stored.len(),
                started,
                &None,
                report,
            )
            .await;
        }
    }

    /// Tell the sender about a refusal. False when nobody can be told.
    async fn report_refusal(&self, mail_root: &Path, refusal: &Refusal, data: &Bytes) -> bool {
        if self.authenticated_user.is_none() {
            return false;
        }
        let Some(sender) = self.tx.mail_from.clone().filter(|from| !from.is_empty()) else {
            return false;
        };
        // The address the sender knows; an alias does not give away where it
        // leads. Of several, the first that wants to hear of a failure.
        let Some(group) = self.tx.groups.iter().find(|group| {
            group.targets.contains(&refusal.rcpt)
                && group
                    .dsn
                    .notify
                    .as_ref()
                    .is_none_or(|notify| notify.failure && !notify.never)
        }) else {
            return false;
        };
        let notification = report(&sender, &group.given, refusal, &group.dsn, data);
        let root = mail_root.to_path_buf();
        // As for other reports, the message's protection and priority.
        let options = QueueOptions {
            require_tls: self.tx.require_tls,
            mt_priority: self.tx.mt_priority,
            ..Default::default()
        };
        let (options, link) = self.linked(options);
        let to = sender.clone();
        let queued = tokio::task::spawn_blocking(move || {
            rmail_common::outbound::queue_bounce(&root, &to, notification.as_bytes(), options)
        })
        .await;
        match queued {
            Ok(Ok(file)) => {
                record_linked(link, &sender, &file, None);
                session_log!(self, "info", "sieve_reject_reported", { "message_id": self.message_id, "rcpt": refusal.rcpt });
                true
            }
            Ok(Err(error)) => {
                session_log!(self, "error", "dsn_queue_failed", { "message_id": self.message_id, "rcpt": refusal.rcpt, "error": error.to_string() });
                false
            }
            Err(_) => false,
        }
    }
}

/// At most `limit` bytes of `text`, cut between characters.
fn cut(text: &str, limit: usize) -> &str {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Lines ending in CRLF, without other control characters.
fn text_lines(text: &str) -> String {
    text.lines()
        .map(|line| {
            let line: String = line
                .chars()
                .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
                .collect();
            format!("{line}\r\n")
        })
        .collect()
}

fn report(
    sender: &str,
    recipient: &str,
    refusal: &Refusal,
    dsn: &DsnOptions,
    data: &[u8],
) -> String {
    let boundary = new_tracking_id("dsn");
    let message_id = new_message_id(crate::server_hostname());
    let date = chrono::Utc::now().to_rfc2822();
    let host = dsn_header_value(crate::server_hostname());
    let sender = dsn_header_value(sender);
    let recipient = dsn_header_value(recipient);
    let reason = text_lines(cut(refusal.reason.trim(), MAX_REPORT_REASON));
    let headers = relay_form::for_next_hop(trace_headers::returned_headers(data), true);
    let headers = String::from_utf8_lossy(&headers);
    let original_recipient = dsn
        .original_recipient
        .as_ref()
        .map(|(kind, address)| {
            format!(
                "Original-Recipient: {}; {}\r\n",
                dsn_header_value(kind),
                dsn_header_value(address)
            )
        })
        .unwrap_or_default();
    let (from, kind, status) = if refusal.extended {
        let envelope_id = dsn
            .envelope_id
            .as_deref()
            .map(|id| format!("Original-Envelope-Id: {}\r\n", dsn_header_value(id)))
            .unwrap_or_default();
        (
            format!("Mail Delivery Subsystem <MAILER-DAEMON@{host}>"),
            "delivery-status",
            format!(
                "Reporting-MTA: dns; {host}\r\n{envelope_id}Arrival-Date: {date}\r\n\r\n\
                 {original_recipient}Final-Recipient: rfc822; {recipient}\r\n\
                 Action: failed\r\nStatus: 5.7.1\r\n"
            ),
        )
    } else {
        let original_id = rmail_sieve::Message::new(data, "", "")
            .first_header("message-id")
            .map(|id| format!("Original-Message-ID: {}\r\n", dsn_header_value(id)))
            .unwrap_or_default();
        (
            format!("<{recipient}>"),
            "disposition-notification",
            format!(
                "Reporting-UA: {host}; rMail\r\n{original_recipient}\
                 Final-Recipient: rfc822; {recipient}\r\n{original_id}\
                 Disposition: automatic-action/MDN-sent-automatically; deleted\r\n"
            ),
        )
    };
    format!(
        "From: {from}\r\n\
         To: <{sender}>\r\n\
         Subject: Message refused by <{recipient}>\r\n\
         Date: {date}\r\n\
         Message-ID: {message_id}\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type={kind}; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         The mail filter of <{recipient}> refused your message:\r\n\
         \r\n\
         {reason}\
         \r\n\
         --{boundary}\r\n\
         Content-Type: message/{kind}\r\n\
         \r\n\
         {status}\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/rfc822-headers\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         {headers}\
         \r\n\
         --{boundary}--\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_are_valid_whatever_the_reason() {
        assert_eq!(reply("No.", false), "550 5.7.1 No.\r\n");
        assert_eq!(
            reply("One\r\n\r\nthree\u{7}\n", false),
            "550-5.7.1 One\r\n550-5.7.1 \r\n550 5.7.1 three \r\n"
        );
        let standard = "550 5.7.1 The recipient refuses this message\r\n";
        assert_eq!(reply(" \r\n", false), standard);
        assert_eq!(reply("Nej, på ingen måde", false), standard);
        assert_eq!(
            reply("Nej, på ingen måde", true),
            "550 5.7.1 Nej, på ingen måde\r\n"
        );
        for long in ["å".repeat(100_000), "x\n".repeat(1000), "\r".repeat(9000)] {
            let reply = reply(&long, true);
            let lines: Vec<&str> = reply.split_inclusive("\r\n").collect();
            assert!(lines.len() <= MAX_REPLY_LINES);
            assert!(lines.iter().all(|line| line.len() <= MAX_REPLY_LINE));
            assert!(lines.last().unwrap().starts_with("550 5.7.1 "));
            assert!(
                lines[..lines.len() - 1]
                    .iter()
                    .all(|line| line.starts_with("550-5.7.1 "))
            );
        }
    }
}
