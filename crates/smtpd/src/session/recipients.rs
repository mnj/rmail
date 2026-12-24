//! RCPT TO: resolving a recipient to local mailboxes, alias or catchall
//! targets, or an authenticated relay destination.

use anyhow::Result;
use rmail_common::db;
use rmail_common::outbound::{DsnNotify, DsnOptions};

use super::delivery::OVER_QUOTA;
use super::{Flow, RecipientGroup, Session, SmtpReader, reply, session_log};
use crate::SmtpService;
use crate::protocol::{self, parse_rcpt_to_args};

const TEMPORARY_ERROR: &[u8] = b"451 4.3.0 Temporary local error\r\n";
const TOO_MANY_RECIPIENTS: &[u8] = b"452 4.5.3 Too many recipients\r\n";

/// NOTIFY as honored for a client that did not authenticate. A success report
/// goes to the envelope sender, which such a client can set to anyone, so
/// SUCCESS is dropped: it would make this server send mail to an address of
/// the client's choosing. Failure and delay reports are kept.
fn unverified_notify(mut notify: DsnNotify) -> DsnNotify {
    notify.success = false;
    // Nothing left to report is NEVER (the queue refuses an empty NOTIFY).
    notify.never = !(notify.failure || notify.delay);
    notify
}

/// NOTIFY for the one copy that several addresses lead to: every report one
/// of them asked for. Without NOTIFY those are failures and delays.
fn combined_notify(one: Option<DsnNotify>, other: Option<DsnNotify>) -> Option<DsnNotify> {
    let (one, other) = match (one, other) {
        (Some(one), Some(other)) => (one, other),
        (Some(asked), None) | (None, Some(asked)) if asked.success => {
            let usual = DsnNotify {
                failure: true,
                delay: true,
                ..Default::default()
            };
            (asked, usual)
        }
        _ => return None,
    };
    Some(DsnNotify {
        success: one.success || other.success,
        failure: one.failure || other.failure,
        delay: one.delay || other.delay,
        never: one.never && other.never,
    })
}

/// Every address of `domain` lives on this server. A domain with its own
/// transport route is split: the server the route names has the rest.
fn hosted_here(db_path: &str, domain: &str) -> Result<bool> {
    Ok(db::is_local_domain(db_path, domain)?
        && rmail_common::transport::get_route(std::path::Path::new(db_path), domain)?.is_none())
}

/// Outcome of resolving one RCPT address.
/// For signed-in senders, who may be colleagues of the recipient and of the
/// administrator who can fix it.
const UNKNOWN_HERE: &[u8] = b"550 5.1.1 No such user. Administrator: create the mailbox, or if another server also has users of this domain, add a delivery route to it\r\n";

enum Decision {
    Accept {
        targets: Vec<String>,
        /// Alias/catchall expansion (server-side forwarding).
        forwarded: bool,
    },
    Reject(&'static [u8]),
}

impl Session {
    pub(super) async fn rcpt(&mut self, reader: &mut SmtpReader, args: &str) -> Result<Flow> {
        if !self.tx.active {
            return reply(reader, b"503 5.5.1 MAIL required before RCPT\r\n").await;
        }
        let parsed = match parse_rcpt_to_args(args, self.tx.smtp_utf8) {
            Ok(parsed) => parsed,
            Err(protocol::EnvelopeError::UnsupportedParameter) => {
                return reply(reader, b"555 5.5.4 Unsupported RCPT TO parameter\r\n").await;
            }
            Err(protocol::EnvelopeError::Syntax) => {
                return reply(reader, b"501 5.5.2 Syntax: RCPT TO:<address>\r\n").await;
            }
        };
        let address = parsed.recipient;
        let notify = if self.authenticated_user.is_some() {
            parsed.dsn_notify
        } else {
            parsed.dsn_notify.map(unverified_notify)
        };
        let dsn = DsnOptions {
            envelope_id: self.tx.dsn.envelope_id.clone(),
            return_content: self.tx.dsn.return_content,
            notify,
            original_recipient: parsed.original_recipient,
        };
        let (targets, forwarded) = match self.resolve_recipient(&address).await {
            Decision::Reject(rejection) => return reply(reader, rejection).await,
            Decision::Accept { targets, forwarded } => (targets, forwarded),
        };
        if let Some(retry) = self.greylist_defer(&address) {
            session_log!(self, "info", "rcpt_greylisted", { "rcpt": address, "retry_after_secs": retry });
            return reply(reader, b"451 4.7.1 Greylisted, please try again later\r\n").await;
        }
        // Refused now, a full mailbox costs the sender no upload and the
        // other recipients nothing.
        let mailboxes = self
            .full_mailboxes(&targets, self.tx.declared_size as u64)
            .await;
        if mailboxes.len() == targets.len() && mailboxes.iter().all(|(_, full)| *full) {
            session_log!(self, "info", "rcpt_over_quota", { "rcpt": address });
            return reply(reader, format!("{OVER_QUOTA}\r\n").as_bytes()).await;
        }
        self.tx.groups.push(RecipientGroup {
            given: address.clone(),
            targets: targets.clone(),
            dsn: dsn.clone(),
        });
        self.tx.given_rcpts.push(address.clone());
        for target in targets {
            if forwarded {
                self.forwarded_recipient
                    .insert(target.clone(), self.generation);
            }
            // An account named twice, also through aliases, gets one copy.
            // The groups have the reply and the reports for each address.
            if !self.tx.rcpts.contains(&target) {
                self.recipient_dsn
                    .insert(target.clone(), (self.generation, dsn.clone()));
                self.tx.rcpts.push(target);
            } else if let Some((_, options)) = self.recipient_dsn.get_mut(&target) {
                options.notify = combined_notify(options.notify.take(), dsn.notify.clone());
            }
        }
        session_log!(self, "info", "rcpt_accepted", { "rcpt": address, "recipient_count": self.tx.rcpts.len() });
        reply(reader, b"250 2.1.5 Recipient OK\r\n").await
    }

    /// Greylisting applies only to unauthenticated inbound SMTP from a known
    /// peer; authenticated submission and LMTP are never delayed.
    fn greylist_defer(&self, address: &str) -> Option<u64> {
        if !self.security.greylist_enabled || !self.is_inbound() {
            return None;
        }
        let ip = self.peer?.ip();
        if ip.is_loopback() {
            return None;
        }
        let from = self.tx.mail_from.as_deref().unwrap_or("");
        match rmail_common::greylist::global().check(
            ip,
            from,
            address,
            std::time::Duration::from_secs(self.security.greylist_delay_secs),
        ) {
            rmail_common::greylist::GreylistDecision::Accept => None,
            rmail_common::greylist::GreylistDecision::Defer { retry_after_secs } => {
                Some(retry_after_secs)
            }
        }
    }

    /// Mailbox first, then alias, then the domain catchall; anything else is
    /// relayed only for authenticated clients.
    async fn resolve_recipient(&self, address: &str) -> Decision {
        let Some(db_path) = self.db_path.clone() else {
            return Decision::Reject(b"451 4.3.0 Recipient database unavailable\r\n");
        };
        // Addresses count as well: many may lead to the same account.
        let taken = self.tx.rcpts.len().max(self.tx.groups.len());
        let room = self.max_recipients.saturating_sub(taken);

        let mailbox = self
            .lookup(address, "mailbox", {
                let db_path = db_path.clone();
                let address = address.to_string();
                move || {
                    if address.contains('@') {
                        db::get_mailbox(db_path, &address)
                    } else {
                        db::find_mailbox_by_localpart(db_path, &address)
                    }
                }
            })
            .await;
        match mailbox {
            Err(()) => return Decision::Reject(TEMPORARY_ERROR),
            Ok(Some(_)) if room == 0 => return Decision::Reject(TOO_MANY_RECIPIENTS),
            Ok(Some(mailbox)) => {
                return Decision::Accept {
                    targets: vec![mailbox.address],
                    forwarded: false,
                };
            }
            Ok(None) => {}
        }

        let Some((_, domain)) = address.split_once('@') else {
            return Decision::Reject(b"550 5.1.3 Bad destination address\r\n");
        };

        // A bounce to an address SRS rewrote goes back to the original sender.
        let srs_domain = self.security.srs_domain.trim();
        if !srs_domain.is_empty()
            && domain.eq_ignore_ascii_case(srs_domain)
            && let Some((local, _)) = address.rsplit_once('@')
            && rmail_common::srs::is_srs(local)
        {
            return match rmail_common::srs::reverse(local, crate::srs_key()) {
                Ok(_) if room == 0 => Decision::Reject(TOO_MANY_RECIPIENTS),
                Ok(original) => self.forward_to(address, vec![original]).await,
                Err(error) => {
                    session_log!(self, "info", "srs_rejected", { "rcpt": address, "reason": format!("{error:#}") });
                    Decision::Reject(b"550 5.1.1 Invalid or expired return address\r\n")
                }
            };
        }

        let alias = self
            .lookup(address, "alias", {
                let db_path = db_path.clone();
                let address = address.to_string();
                move || db::get_alias_targets(&db_path, &address)
            })
            .await;
        match alias {
            Err(()) => return Decision::Reject(TEMPORARY_ERROR),
            Ok(Some(targets)) => {
                session_log!(self, "info", "rcpt_alias", { "rcpt": address, "targets": targets });
                let lmtp = self.service == SmtpService::Lmtp;
                if lmtp && targets.len() == 1 {
                    match self.is_mailbox(address, &targets[0]).await {
                        Err(()) => return Decision::Reject(TEMPORARY_ERROR),
                        Ok(true) => {}
                        Ok(false) => {
                            return Decision::Reject(
                                b"550 5.1.1 LMTP alias has a non-local target\r\n",
                            );
                        }
                    }
                }
                return if lmtp && targets.len() != 1 {
                    Decision::Reject(b"550 5.1.1 LMTP alias must resolve to one local mailbox\r\n")
                } else if targets.is_empty() {
                    Decision::Reject(b"550 5.1.1 Alias has no targets\r\n")
                } else if targets.len() > room {
                    Decision::Reject(TOO_MANY_RECIPIENTS)
                } else {
                    self.forward_to(address, targets).await
                };
            }
            Ok(None) => {}
        }

        let relay_db = db_path.clone();
        let catchall = self
            .lookup(address, "catchall", {
                let domain = domain.to_string();
                move || db::get_catchall(db_path, &domain)
            })
            .await;
        match catchall {
            Err(()) => Decision::Reject(TEMPORARY_ERROR),
            Ok(Some(target)) => {
                session_log!(self, "info", "rcpt_catchall", { "rcpt": address, "target": target });
                if self.service == SmtpService::Lmtp {
                    match self.is_mailbox(address, &target).await {
                        Err(()) => return Decision::Reject(TEMPORARY_ERROR),
                        Ok(true) => {}
                        Ok(false) => {
                            return Decision::Reject(
                                b"550 5.1.1 LMTP catchall has a non-local target\r\n",
                            );
                        }
                    }
                }
                if room == 0 {
                    Decision::Reject(TOO_MANY_RECIPIENTS)
                } else {
                    self.forward_to(address, vec![target]).await
                }
            }
            // Not local: relay only for authenticated clients.
            Ok(None) if self.authenticated_user.is_some() => {
                let hosted = self
                    .lookup(address, "domain", {
                        let domain = domain.to_string();
                        move || hosted_here(&relay_db, &domain)
                    })
                    .await;
                match hosted {
                    Err(()) => Decision::Reject(TEMPORARY_ERROR),
                    // Relayed, it would only come back to be refused.
                    Ok(true) => Decision::Reject(UNKNOWN_HERE),
                    Ok(false) if room == 0 => Decision::Reject(TOO_MANY_RECIPIENTS),
                    Ok(false) => Decision::Accept {
                        targets: vec![address.to_string()],
                        forwarded: false,
                    },
                }
            }
            Ok(None) => Decision::Reject(b"550 5.1.1 No such user\r\n"),
        }
    }

    /// `address` leads to `targets`. Mailboxes here are named as they are
    /// stored; the rest is for other servers to read, and stays as it is.
    async fn forward_to(&self, address: &str, targets: Vec<String>) -> Decision {
        let Some(db_path) = self.db_path.clone() else {
            return Decision::Reject(TEMPORARY_ERROR);
        };
        let stored = self.lookup(address, "target", move || db::as_stored(db_path, targets));
        match stored.await {
            Err(()) => Decision::Reject(TEMPORARY_ERROR),
            Ok(targets) => Decision::Accept {
                targets,
                forwarded: true,
            },
        }
    }

    /// Run a blocking database lookup, logging failures.
    async fn lookup<T, F>(&self, address: &str, lookup: &str, work: F) -> Result<T, ()>
    where
        T: Send + 'static,
        F: FnOnce() -> anyhow::Result<T> + Send + 'static,
    {
        match tokio::task::spawn_blocking(work).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => {
                session_log!(self, "error", "recipient_lookup_failed", { "rcpt": address, "lookup": lookup, "error": error.to_string() });
                Err(())
            }
            Err(error) => {
                session_log!(self, "error", "recipient_lookup_failed", { "rcpt": address, "lookup": "task", "error": error.to_string() });
                Err(())
            }
        }
    }

    /// Whether `target`, which `address` leads to, is a mailbox here (LMTP
    /// never relays).
    async fn is_mailbox(&self, address: &str, target: &str) -> Result<bool, ()> {
        let Some(db_path) = self.db_path.clone() else {
            return Ok(false);
        };
        let target = target.to_string();
        self.lookup(address, "target", move || {
            // Not an address, so nobody's.
            if rmail_common::domain::canonicalize_mailbox_address(&target).is_err() {
                return Ok(false);
            }
            db::mailbox_exists(db_path, &target)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_copy_has_the_reports_every_address_asked_for() {
        let notify = |success, failure, delay| {
            Some(DsnNotify {
                success,
                failure,
                delay,
                never: !(success || failure || delay),
            })
        };
        let never = notify(false, false, false);
        for (one, other, both) in [
            (None, None, None),
            (None, never.clone(), None),
            (None, notify(false, true, false), None),
            (None, notify(true, false, false), notify(true, true, true)),
            (never.clone(), never.clone(), never.clone()),
            (
                never,
                notify(false, true, false),
                notify(false, true, false),
            ),
            (
                notify(true, false, false),
                notify(false, false, true),
                notify(true, false, true),
            ),
        ] {
            assert_eq!(combined_notify(one.clone(), other.clone()), both);
            assert_eq!(combined_notify(other, one), both);
        }
    }
}
