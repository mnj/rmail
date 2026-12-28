//! The session's part of a message's history
//! ([`rmail_common::message_trace`]): what became of it for each recipient,
//! and why.

use std::path::Path;

use rmail_common::message_trace::{Facts, Link, Outcome};
use rmail_common::outbound::QueueOptions;
use rmail_common::tracking::{TrackingEvent, new_tracking_id};

use super::Session;
use super::delivery::{DeliveryReport, NOT_PASSED_ON, REFUSED};
use crate::SmtpService;
use crate::protocol::{Command as SmtpCommand, parse_mail_from_args, parse_rcpt_to_args};
use crate::trace::emit_tracking;

/// A MAIL or RCPT, noted before it runs: only afterwards is it known whether
/// it was accepted.
pub(super) enum EnvelopeStep {
    Sender(Option<String>),
    Recipient {
        address: Option<String>,
        /// Recipients accepted before.
        accepted: usize,
    },
}

/// The code a reply starts with.
fn reply_code(status: &str) -> Option<u16> {
    status.get(..3)?.parse().ok()
}

impl Session {
    /// Add a step to the history of the current message. `detail` is what was
    /// said, with a reply code first if it has one.
    pub(super) fn record(&self, phase: &str, facts: Facts, detail: Option<String>) {
        let event = self.step(phase, facts, detail);
        emit_tracking(event);
    }

    pub(super) fn step(&self, phase: &str, facts: Facts, detail: Option<String>) -> TrackingEvent {
        let mut event = self
            .trace
            .event(self.peer, self.message_id.clone(), "message", phase);
        event.smtp_code = detail.as_deref().and_then(reply_code);
        event.detail = detail;
        event.facts = Some(Box::new(facts));
        event
    }

    pub(super) fn envelope_step(&self, command: &SmtpCommand<'_>) -> Option<EnvelopeStep> {
        match command {
            SmtpCommand::Mail(args) if !self.tx.active => Some(EnvelopeStep::Sender(
                parse_mail_from_args(args)
                    .ok()
                    .map(|parsed| parsed.sender.unwrap_or_default()),
            )),
            SmtpCommand::Rcpt(args) if self.tx.active => Some(EnvelopeStep::Recipient {
                address: parse_rcpt_to_args(args, self.tx.smtp_utf8)
                    .ok()
                    .map(|parsed| parsed.recipient),
                accepted: self.tx.groups.len(),
            }),
            _ => None,
        }
    }

    pub(super) fn record_envelope(&self, step: EnvelopeStep) {
        let refusal = |facts: Facts, phase| {
            let reply = self.trace.last_reply();
            let outcome = Outcome::of_refusal(reply.as_deref().and_then(reply_code));
            self.record(
                phase,
                Facts {
                    outcome: Some(outcome),
                    host: self.helo_name.clone(),
                    user: self.authenticated_user.clone(),
                    ..facts
                },
                reply,
            );
        };
        match step {
            EnvelopeStep::Sender(sender) if !self.tx.active => {
                let facts = Facts {
                    sender,
                    ..Default::default()
                };
                refusal(facts, "sender_refused");
            }
            EnvelopeStep::Sender(_) => {}
            EnvelopeStep::Recipient { accepted, .. } if self.tx.groups.len() > accepted => {
                for group in &self.tx.groups[accepted..] {
                    self.record(
                        "recipient_accepted",
                        Facts {
                            sender: Some(self.tx.mail_from.clone().unwrap_or_default()),
                            // A held message is resolved when it is released.
                            targets: match self.tx.release_at {
                                Some(_) => Vec::new(),
                                None => group.targets.clone(),
                            },
                            ..Facts::of(&group.given, Outcome::Unfinished)
                        },
                        None,
                    );
                }
            }
            // Without a recipient this would be about all of them.
            EnvelopeStep::Recipient { address: None, .. } => {}
            EnvelopeStep::Recipient { address, .. } => {
                let facts = Facts {
                    sender: Some(self.tx.mail_from.clone().unwrap_or_default()),
                    recipient: address,
                    ..Default::default()
                };
                refusal(facts, "recipient_refused");
            }
        }
    }

    /// The message itself arrived.
    pub(super) fn record_content(&self, data: &[u8]) {
        self.record(
            "content_received",
            Facts {
                sender: Some(self.tx.mail_from.clone().unwrap_or_default()),
                header_id: rmail_common::message_trace::header_id(data),
                host: self.helo_name.clone(),
                user: self.authenticated_user.clone(),
                tls: Some(self.encrypted),
                ..Default::default()
            },
            Some(format!("{} recipients", self.tx.rcpts.len())),
        );
    }

    /// The message was refused for everyone who does not have it.
    pub(super) fn record_refusal(&self, status: &str) {
        let facts = Facts {
            outcome: Some(Outcome::of_refusal(reply_code(status))),
            ..Default::default()
        };
        self.record("content_refused", facts, Some(status.to_string()));
    }

    /// What became of the recipients nothing was stored or queued for, and of
    /// the addresses that only stand for others.
    pub(super) fn record_report(&self, report: &DeliveryReport) {
        let lmtp = self.service == SmtpService::Lmtp;
        let taken = if lmtp {
            report.any_accepted()
        } else {
            report.accepted()
        };
        for rcpt in &self.tx.rcpts {
            let Some(status) = report.failure(rcpt) else {
                continue;
            };
            let outcome = if [REFUSED, NOT_PASSED_ON].contains(&status) {
                Outcome::Refused
            } else if taken && !lmtp {
                // The client will not send it again.
                Outcome::Bounced
            } else {
                Outcome::of_refusal(reply_code(status))
            };
            self.record(
                "not_delivered",
                Facts::of(rcpt, outcome),
                Some(status.to_string()),
            );
        }
        if taken {
            let facts = Facts {
                outcome: Some(Outcome::Forwarded),
                ..Default::default()
            };
            let mut event = self.step("accepted", facts, None);
            event.smtp_code = Some(250);
            event.detail = Some(format!(
                "{}recipients={} partial_failures={}",
                if lmtp { "lmtp " } else { "accepted " },
                if lmtp {
                    self.tx.groups.len()
                } else {
                    self.tx.rcpts.len()
                },
                self.tx.rcpts.iter().any(|rcpt| !report.reached(rcpt)),
            ));
            emit_tracking(event);
        } else {
            self.record_refusal(report.refusal());
        }
    }

    /// The options to queue a message with that this server writes because of
    /// the current one, and what links the two in the history.
    pub(super) fn linked(&self, options: QueueOptions) -> (QueueOptions, Link) {
        let id = new_tracking_id("message");
        let link = Link::new("smtpd", self.message_id.as_deref().unwrap_or_default(), &id);
        let options = QueueOptions {
            tracking_id: Some(id),
            ..options
        };
        (options, link)
    }
}

/// Record that the linked message is in the queue as `file`; see
/// [`Link::queued`].
pub(super) fn record_linked(link: Link, recipient: &str, file: &Path, account: Option<&str>) {
    for event in link.queued(recipient, file, account) {
        emit_tracking(event);
    }
}
