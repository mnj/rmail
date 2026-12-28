//! Per-recipient delivery: local mailboxes (INBOX or Junk) or the outbound
//! queue, with ARC sealing for forwarded mail.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use rmail_common::dav::imip::Verified;
use rmail_common::mail_auth::{AuthenticationResults, AuthenticationScope};
use rmail_common::message_trace::{Facts, Outcome, queue_file};
use rmail_common::outbound::SignAs;
use rmail_common::part_delivered::{self, Fingerprint};
use rmail_common::turns::Turns;
use rmail_common::{db, imap_state, metrics, relay_form, trace_headers};

use super::filter::{self, Filter};
use super::history::record_linked;
use super::refusal::Refusal;
use super::{RecipientGroup, Session, session_log};
use crate::SmtpService;
use crate::dsn::{FailedRecipient, queue_failure_notification, queue_local_success_notification};
use crate::trace::emit_tracking;

const DELIVERED: &str = "250 2.1.5 Delivered";
pub(super) const TEMPORARY_FAILURE: &str = "451 4.3.0 Temporary delivery failure";
pub(super) const OVER_QUOTA: &str = "452 4.2.2 Mailbox storage limit exceeded";
/// The recipient's own script refused the message; [`Refusal`] has its words.
pub(super) const REFUSED: &str = "550 5.7.1 The recipient refuses this message";
const SHUTTING_DOWN: &str = "421 4.3.2 The server is shutting down, please try again";
/// See `passing_on`.
pub(super) const NOT_PASSED_ON: &str = "550 5.7.1 Not forwarded: neither DKIM nor SPF shows that the message is from the domain in its From address";
pub(super) const NOT_PASSED_ON_YET: &str =
    "451 4.7.1 DNS failure while checking where the message is from, please try again";
const MAIL_LOOP: &str = "554 5.4.6 Mail loop: this message was already forwarded for the recipient";

/// What became of the message, per delivery target.
pub(super) struct DeliveryReport {
    status: HashMap<String, &'static str>,
    /// Recipients whose Sieve script refused the message.
    pub refusals: Vec<Refusal>,
    /// Redirects left out because the account's own copy could not be
    /// stored: the account and the addresses.
    postponed: Vec<(String, Vec<String>)>,
    /// Time spent on Sieve scripts, waiting for a turn included.
    filtering: Duration,
    /// Time spent waiting to write to mailboxes.
    waiting: Duration,
    /// The sender cannot be told about a failure, and the client gets one
    /// reply for all recipients.
    untold: bool,
    /// The client is a mail server, which keeps a message it is told to send
    /// again. A person's mail program shows them an error, and what they send
    /// then is another message.
    resends: bool,
    /// How recipients that have the message are found when the client sends
    /// it again; `None` when it could be mistaken for another.
    fingerprint: Option<Fingerprint>,
    /// Those that have it from an earlier time.
    earlier: Vec<String>,
    /// The reply that asks the client to send it again, though some have it.
    again: Option<&'static str>,
}

impl DeliveryReport {
    fn new(targets: &[String]) -> Self {
        Self {
            status: targets
                .iter()
                .map(|target| (target.clone(), TEMPORARY_FAILURE))
                .collect(),
            refusals: Vec::new(),
            postponed: Vec::new(),
            filtering: Duration::ZERO,
            waiting: Duration::ZERO,
            untold: false,
            resends: false,
            fingerprint: None,
            earlier: Vec::new(),
            again: None,
        }
    }

    fn delivered(&mut self, target: &str) {
        self.status.insert(target.to_string(), DELIVERED);
    }

    /// A target the message already reached stays delivered: a script may
    /// file two copies, and reporting the second one's failure would make
    /// the client send the message again.
    pub(super) fn failed(&mut self, target: &str, status: &'static str) {
        if !self.reached(target) {
            self.status.insert(target.to_string(), status);
        }
    }

    pub(super) fn reached(&self, target: &str) -> bool {
        self.status.get(target) == Some(&DELIVERED)
    }

    /// The reply for a target the message did not reach.
    pub(super) fn failure(&self, target: &str) -> Option<&'static str> {
        self.status
            .get(target)
            .copied()
            .filter(|status| *status != DELIVERED)
    }

    pub(super) fn any_accepted(&self) -> bool {
        self.status.values().any(|status| *status == DELIVERED)
    }

    /// The client is told that the message was accepted.
    pub(super) fn accepted(&self) -> bool {
        self.any_accepted() && self.again.is_none()
    }

    /// The server stopped before everyone could be served.
    pub(super) fn cut_short(&self) -> bool {
        self.status.values().any(|status| *status == SHUTTING_DOWN)
    }

    /// The reply that keeps the message with its client, though some have it,
    /// when a recipient that may be reached later would lose it.
    ///
    /// A sender that can be told gets no report about a failure that passes,
    /// unless those who have the message would get it twice. They do hear of
    /// a full mailbox at once, since that can last. When the sender cannot be
    /// told it is kept for that as well, but not for one behind an alias that
    /// reached someone.
    fn try_again(&self, groups: &[RecipientGroup]) -> Option<&'static str> {
        if !self.any_accepted() {
            return None;
        }
        if !self.untold {
            return self.passing_failure().filter(|_| self.comes_again());
        }
        let full = |group: &RecipientGroup| {
            self.group_status(group) == OVER_QUOTA && !self.partly_reached(group)
        };
        self.passing_failure()
            .or_else(|| groups.iter().any(full).then_some(OVER_QUOTA))
    }

    /// Whether the client keeps the message for those who failed, and those
    /// who have it can be told apart when it comes again.
    fn comes_again(&self) -> bool {
        self.resends && self.fingerprint.is_some()
    }

    /// The status of a recipient that may well be reached soon.
    fn passing_failure(&self) -> Option<&'static str> {
        [SHUTTING_DOWN, TEMPORARY_FAILURE, NOT_PASSED_ON_YET]
            .into_iter()
            .find(|status| self.status.values().any(|found| found == status))
    }

    /// The status of the address a client gave: that of its first target
    /// the message did not reach. A forward that leads back here is no
    /// failure when another target of the same address got the message, and
    /// does not hide that another failed; neither does a refusal. A forward
    /// that this server left out is like one that leads back.
    pub(super) fn group_status(&self, group: &RecipientGroup) -> &'static str {
        let left_out = |status: &str| [MAIL_LOOP, NOT_PASSED_ON].contains(&status);
        let nobody_else = group
            .targets
            .iter()
            .all(|target| self.failure(target).is_some_and(left_out));
        let mut statuses = group.targets.iter().map(|target| {
            self.status
                .get(target)
                .copied()
                .unwrap_or(TEMPORARY_FAILURE)
        });
        let refused = statuses.clone().any(|status| status == REFUSED);
        statuses
            .find(|status| match *status {
                DELIVERED | REFUSED => false,
                MAIL_LOOP | NOT_PASSED_ON => nobody_else,
                _ => true,
            })
            .unwrap_or(if refused { REFUSED } else { DELIVERED })
    }

    fn looped(&self, target: &str) -> bool {
        self.status.get(target) == Some(&MAIL_LOOP)
    }

    /// The message reached some of the targets behind an address, not all.
    /// Where it came back from, it has been before.
    fn partly_reached(&self, group: &RecipientGroup) -> bool {
        let reached = |target: &String| self.reached(target) || self.looped(target);
        group.targets.iter().any(reached)
            && ![DELIVERED, MAIL_LOOP, NOT_PASSED_ON].contains(&self.group_status(group))
    }

    /// The reply when the message reached nobody: temporary while any target
    /// might still be reached.
    pub(super) fn refusal(&self) -> &'static str {
        self.again.unwrap_or_else(|| {
            [
                SHUTTING_DOWN,
                OVER_QUOTA,
                TEMPORARY_FAILURE,
                NOT_PASSED_ON_YET,
                REFUSED,
                NOT_PASSED_ON,
            ]
            .into_iter()
            .find(|status| self.status.values().any(|found| found == status))
            .unwrap_or(MAIL_LOOP)
        })
    }
}

/// Alias/catchall targets of the current transaction are forwarded mail.
pub(crate) fn is_forwarded_recipient(
    recipients: &HashMap<String, u64>,
    recipient: &str,
    transaction_generation: u64,
) -> bool {
    recipients
        .get(recipient)
        .is_some_and(|generation| *generation == transaction_generation)
}

/// Whom of a message's recipients this server serves, by what rules, and
/// where their domains' mail is archived. Read before anything is stored: a
/// lookup that fails is no answer, and nobody has the message yet when the
/// client is asked to come back.
#[derive(Default)]
pub(super) struct Served {
    /// The storage quota of each local mailbox.
    quotas: HashMap<String, Option<u64>>,
    /// The active Sieve script of those that have one.
    scripts: HashMap<String, String>,
    /// The archive of each domain whose mail is journaled.
    archives: HashMap<String, String>,
}

impl Served {
    fn look_up(db_path: &Path, rcpts: &[String], sender: Option<&str>) -> Result<Self> {
        let mut served = Self::default();
        let mut domains: Vec<String> = sender.and_then(domain_of).into_iter().collect();
        for rcpt in rcpts {
            // Not an address: nobody's, whatever the database says.
            if rmail_common::domain::canonicalize_mailbox_address(rcpt).is_err() {
                continue;
            }
            if let Some(mailbox) = db::get_mailbox(db_path, rcpt)? {
                served.quotas.insert(rcpt.clone(), mailbox.quota_bytes);
                let script = db::get_active_sieve_script(db_path, rcpt)
                    .with_context(|| format!("reading the filter rules of {rcpt}"))?;
                if let Some(script) = script {
                    served.scripts.insert(rcpt.clone(), script);
                }
                domains.extend(domain_of(rcpt));
            }
        }
        domains.sort();
        domains.dedup();
        for domain in domains {
            if let Some(archive) = rmail_common::journal::archive_of(db_path, &domain)? {
                served.archives.insert(domain, archive);
            }
        }
        Ok(served)
    }

    fn is_local(&self, rcpt: &str) -> bool {
        self.quotas.contains_key(rcpt)
    }

    pub(super) fn quota(&self, rcpt: &str) -> Option<u64> {
        self.quotas.get(rcpt).copied().flatten()
    }
}

fn domain_of(address: &str) -> Option<String> {
    address
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_ascii_lowercase())
}

/// What running the account's Sieve script did with a message.
struct SieveOutcome {
    /// The message was handled (stored, forwarded or discarded).
    stored: bool,
    /// It was stored in one of the account's own mailboxes.
    kept: bool,
}

impl Session {
    pub(super) async fn deliver(
        &self,
        data: &Bytes,
        quarantine: bool,
        auth: &AuthenticationResults,
        verified: &Verified,
    ) -> DeliveryReport {
        let mut report = DeliveryReport::new(&self.tx.rcpts);
        // Mailboxes get the trace headers of final delivery; what is sent on
        // or parsed here is the message as it came.
        let stored = Bytes::from([self.final_headers(auth).as_bytes(), data].concat());
        // Forwarded copies share one ARC-sealed rendition of the message.
        let mut arc_sealed: Option<Vec<u8>> = None;
        let mail_root = PathBuf::from(&self.mail_root);
        // LMTP has a reply for each recipient.
        report.untold = self.service != SmtpService::Lmtp && !self.sender_can_be_told(auth);
        report.resends = self.is_inbound();
        let served = match self.look_up_served().await {
            Ok(served) => served,
            Err(error) => {
                session_log!(self, "error", "recipient_lookup_failed", { "message_id": self.message_id, "error": format!("{error:#}") });
                return report;
            }
        };
        // Nobody has it yet, so that the client can be told to come back.
        if (report.untold || report.resends) && !self.find_earlier(data, &mut report).await {
            return report;
        }
        for rcpt in &self.tx.rcpts {
            if report.earlier.contains(rcpt) {
                continue;
            }
            // Nobody else is served either: whoever is not told that way
            // hears of a failure that is none.
            if report.cut_short() {
                report.failed(rcpt, SHUTTING_DOWN);
                continue;
            }
            let Some((local, domain)) = rcpt.split_once('@') else {
                continue;
            };
            if served.is_local(rcpt) {
                let delivered = self
                    .deliver_local(
                        &mail_root,
                        rcpt,
                        local,
                        domain,
                        &served,
                        data,
                        &stored,
                        quarantine,
                        auth,
                        verified,
                        &mut report,
                    )
                    .await;
                if delivered {
                    self.notify_success(&mail_root, rcpt);
                }
                continue;
            }
            if self.service == SmtpService::Lmtp {
                report.failed(rcpt, "550 5.1.1 LMTP recipient is not a local mailbox");
                continue;
            }
            // Direct authenticated relay is queued as-is; alias/catchall
            // targets are server-side forwarding and carry an ARC set.
            let forwarded =
                is_forwarded_recipient(&self.forwarded_recipient, rcpt, self.generation);
            let marker = if forwarded {
                match self.forwarding_marker(data, rcpt) {
                    Some(marker) => marker,
                    None => {
                        session_log!(self, "warn", "forwarding_loop", { "message_id": self.message_id, "rcpt": rcpt });
                        report.failed(rcpt, MAIL_LOOP);
                        continue;
                    }
                }
            } else {
                String::new()
            };
            if forwarded && let Some(status) = self.held_back(data, auth, rcpt).await {
                // Nothing shows that the sender's address is theirs, so the
                // client has to keep what may still be passed on.
                report.untold |= status == NOT_PASSED_ON_YET;
                report.failed(rcpt, status);
                continue;
            }
            if forwarded && arc_sealed.is_none() {
                match self.arc_seal(data).await {
                    Ok(sealed) => arc_sealed = Some(sealed),
                    Err(error) => {
                        session_log!(self, "error", "arc_seal_failed", { "message_id": self.message_id, "rcpt": rcpt, "error": format!("{error:#}") });
                        continue;
                    }
                }
            }
            let body = if forwarded {
                [marker.as_bytes(), arc_sealed.as_deref().unwrap_or(data)].concat()
            } else {
                data.to_vec()
            };
            let via = forwarded.then(|| {
                let leads_here = |group: &&RecipientGroup| group.targets.contains(rcpt);
                let group = self.tx.groups.iter().find(leads_here);
                group.map_or(rcpt.as_str(), |group| group.given.as_str())
            });
            let sign_as = self.sign_as(auth);
            if self
                .queue_remote(&mail_root, rcpt, body, via, sign_as)
                .await
            {
                report.delivered(rcpt);
            }
        }
        self.settle_refusals(&mail_root, data, &stored, &served, &mut report)
            .await;
        if report.any_accepted() {
            self.journal(&mail_root, data, &served, &mut report).await;
        }
        report.again = report.try_again(&self.tx.groups);
        if report.again.is_some() {
            let mut reached = self.tx.rcpts.clone();
            reached.retain(|rcpt| report.reached(rcpt));
            if self.remember_reached(&report, &reached).await || report.untold {
                session_log!(self, "warn", "message_wanted_again", { "message_id": self.message_id, "delivered": reached, "status": report.again });
            } else {
                // Better the report than the message twice.
                report.again = None;
            }
        }
        if report.again.is_some() || self.service == SmtpService::Lmtp {
            return report;
        }
        // The client is about to hear that the message was accepted, so it
        // does not come again and these are due. The sender is told about
        // the copy that failed.
        if report.any_accepted() {
            for (rcpt, addresses) in std::mem::take(&mut report.postponed) {
                self.sieve_redirect(&mail_root, &rcpt, &addresses, data, auth)
                    .await;
            }
        }
        if !report.earlier.is_empty() {
            self.forget_earlier(&report).await;
        }
        report
    }

    /// Recipients that have the message already, from when its client was
    /// asked to send it again. False when that cannot be found out and it
    /// matters: a failure for one of several would be lost, or repeat the
    /// message for the others.
    async fn find_earlier(&self, data: &Bytes, report: &mut DeliveryReport) -> bool {
        let Some(db_path) = self.db_path.clone() else {
            return true;
        };
        let (data, rcpts) = (data.clone(), self.tx.rcpts.clone());
        let mail_from = self.tx.mail_from.clone().unwrap_or_default();
        let found = tokio::task::spawn_blocking(move || {
            let Some(message) = part_delivered::fingerprint(&mail_from, &data) else {
                return Ok((None, Vec::new()));
            };
            let have = part_delivered::have(Path::new(&db_path), &message, &rcpts)?;
            anyhow::Ok((Some(message), have))
        })
        .await
        .unwrap_or_else(|error| Err(error.into()));
        match found {
            Ok((message, have)) => {
                for rcpt in &have {
                    session_log!(self, "info", "delivered_earlier", { "message_id": self.message_id, "rcpt": rcpt });
                    self.record("had_it", Facts::of(rcpt, Outcome::Delivered), None);
                    report.delivered(rcpt);
                }
                report.fingerprint = message;
                report.earlier = have;
                true
            }
            Err(error) => {
                session_log!(self, "error", "part_delivered_failed", { "message_id": self.message_id, "error": format!("{error:#}") });
                self.tx.rcpts.len() == 1
            }
        }
    }

    /// The message was accepted for everyone. One that is the same later on
    /// was sent anew, or the client did not hear of it: it goes to all.
    async fn forget_earlier(&self, report: &DeliveryReport) {
        let (Some(db_path), Some(message)) = (self.db_path.clone(), report.fingerprint) else {
            return;
        };
        let earlier = report.earlier.clone();
        let forgotten = tokio::task::spawn_blocking(move || {
            part_delivered::forget(Path::new(&db_path), &message, &earlier)
        })
        .await
        .unwrap_or_else(|error| Err(error.into()));
        if let Err(error) = forgotten {
            session_log!(self, "error", "part_delivered_failed", { "message_id": self.message_id, "error": format!("{error:#}") });
        }
    }

    /// The client is to send the message again: note who has it. False when
    /// that failed and they would get it twice.
    async fn remember_reached(&self, report: &DeliveryReport, reached: &[String]) -> bool {
        let (Some(db_path), Some(message)) = (self.db_path.clone(), report.fingerprint) else {
            return false;
        };
        let reached = reached.to_vec();
        let stored = tokio::task::spawn_blocking(move || {
            part_delivered::remember(Path::new(&db_path), &message, &reached)
        })
        .await
        .unwrap_or_else(|error| Err(error.into()));
        if let Err(error) = &stored {
            session_log!(self, "error", "part_delivered_failed", { "message_id": self.message_id, "error": format!("{error:#}") });
        }
        stored.is_ok()
    }

    /// `Return-Path` (RFC 5321 section 4.4) and `Authentication-Results`
    /// (RFC 8601) for the copies stored here. Forged ones were removed when
    /// the message came in.
    fn final_headers(&self, auth: &AuthenticationResults) -> String {
        let host = crate::server_hostname();
        let results = if self.authenticated_user.is_some() {
            // Sent from here: the login vouches for it. The account stays
            // out of the header, since the From address may be an alias.
            format!("Authentication-Results: {host}; auth=pass\r\n")
        } else {
            let scope = self.authentication_scope();
            auth.header(
                host,
                scope,
                self.tx.mail_from.as_deref(),
                self.helo_name.as_deref(),
            )
        };
        trace_headers::return_path(self.tx.mail_from.as_deref()) + &results
    }

    /// The loop marker for the copy that goes to `target`, or `None` when
    /// the message carries it already: it was forwarded for this address
    /// before and came back.
    fn forwarding_marker(&self, data: &[u8], target: &str) -> Option<String> {
        let mut marker = String::new();
        for group in &self.tx.groups {
            // The client may have named the target itself as well, which is
            // no forward.
            if !group.given.eq_ignore_ascii_case(target)
                && group.targets.iter().any(|entry| entry == target)
            {
                if trace_headers::forwarded_before(data, &group.given, crate::srs_key()) {
                    return None;
                }
                marker.push_str(&trace_headers::forwarded_marker(
                    data,
                    &group.given,
                    crate::srs_key(),
                ));
            }
        }
        Some(marker)
    }

    /// Whether the envelope sender may be told about a failure. A null
    /// sender has no address, and one whose domain disowns the message is
    /// most likely a bystander: a report would be backscatter. Anyone else
    /// gets one, which returns only the headers unless the sender signed in.
    pub(super) fn sender_can_be_told(&self, auth: &AuthenticationResults) -> bool {
        let sender = self.tx.mail_from.as_deref().unwrap_or_default();
        !sender.is_empty() && (self.authenticated_user.is_some() || !auth.disowns_sender(sender))
    }

    /// The client is about to hear that the message was accepted, so nobody
    /// will send it again to the recipients it did not reach: tell the
    /// sender about those.
    pub(super) async fn report_failures(
        &self,
        data: &Bytes,
        auth: &AuthenticationResults,
        report: &DeliveryReport,
    ) {
        let failed: Vec<FailedRecipient> = self
            .tx
            .groups
            .iter()
            .filter_map(|group| {
                let status = report.group_status(group);
                // The sender was told when the refusal was settled.
                if status == REFUSED {
                    return None;
                }
                // A loop is for the administrator to end. The log has it; a
                // stranger who writes to the address did nothing wrong.
                if status == MAIL_LOOP && self.authenticated_user.is_none() {
                    return None;
                }
                // Nothing shows that the address is the sender's.
                if status == NOT_PASSED_ON {
                    return None;
                }
                (status != DELIVERED).then(|| FailedRecipient {
                    address: group.given.clone(),
                    // Who is behind an alias, and what became of each, is
                    // not for the sender.
                    status: (!report.partly_reached(group)).then_some(status),
                    dsn: group.dsn.clone(),
                })
            })
            .collect();
        if failed.is_empty() {
            return;
        }
        let addresses: Vec<&str> = failed.iter().map(|f| f.address.as_str()).collect();
        if !self.sender_can_be_told(auth) {
            session_log!(self, "error", "delivery_failure_unreported", { "message_id": self.message_id, "recipients": addresses, "reason": "the sender address is not trustworthy enough for a report" });
            return;
        }
        let addresses = rmail_common::serde_json::json!(addresses);
        let sender = self.tx.mail_from.clone().unwrap_or_default();
        let headers_only = self.tx.body == crate::protocol::MailBody::BinaryMime
            || !rmail_common::outbound::failure_returns_content(
                self.authenticated_user.is_none(),
                self.tx.require_tls,
                &self.tx.dsn,
            );
        // The report has the priority (RFC 6710 section 4.6) and the
        // protection (RFC 8689 section 5) of the message.
        let options = rmail_common::outbound::QueueOptions {
            require_tls: self.tx.require_tls,
            mt_priority: self.tx.mt_priority,
            ..Default::default()
        };
        let (options, link) = self.linked(options);
        let (mail_root, data, to) = (PathBuf::from(&self.mail_root), data.clone(), sender.clone());
        let queued = tokio::task::spawn_blocking(move || {
            queue_failure_notification(&mail_root, &sender, &failed, &data, headers_only, options)
        })
        .await;
        match queued {
            Ok(Ok(report)) => {
                let reported = report.is_some();
                if let Some(file) = report {
                    record_linked(link, &to, &file, None);
                }
                session_log!(self, "warn", "delivery_failure_reported", { "message_id": self.message_id, "recipients": addresses, "reported": reported });
            }
            Ok(Err(error)) => {
                session_log!(self, "error", "dsn_queue_failed", { "message_id": self.message_id, "recipients": addresses, "error": format!("{error:#}") });
            }
            Err(error) => {
                session_log!(self, "error", "dsn_queue_failed", { "message_id": self.message_id, "recipients": addresses, "error": error.to_string() });
            }
        }
    }

    /// Of `targets`, the local mailboxes and whether each has no room for
    /// `size` more bytes. An account whose Sieve script can redirect counts
    /// as having room, since its mail may never be stored.
    pub(super) async fn full_mailboxes(
        &self,
        targets: &[String],
        size: u64,
    ) -> Vec<(String, bool)> {
        let Some(db_path) = self.db_path.clone() else {
            return Vec::new();
        };
        let (mail_root, targets) = (PathBuf::from(&self.mail_root), targets.to_vec());
        tokio::task::spawn_blocking(move || {
            targets
                .into_iter()
                .filter_map(|target| {
                    let mailbox = db::get_mailbox(&db_path, &target).ok()??;
                    // An error here must not refuse mail; storing decides.
                    let full = out_of_space(&db_path, &mail_root, &mailbox, size).unwrap_or(false);
                    Some((target, full))
                })
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    /// A journal copy for each domain whose mail is archived and that
    /// sent (authenticated sender) or received (local recipient) this
    /// message. Failures are logged; the delivery itself stands.
    async fn journal(
        &self,
        mail_root: &Path,
        data: &Bytes,
        served: &Served,
        report: &mut DeliveryReport,
    ) {
        if served.archives.is_empty() {
            return;
        }
        let sender_domain = self.authenticated_user.as_deref().and_then(domain_of);
        // Local recipients the message reached.
        let mut receiving: Vec<String> = Vec::new();
        for rcpt in &self.tx.rcpts {
            if report.reached(rcpt)
                && !report.earlier.contains(rcpt)
                && served.is_local(rcpt)
                && let Some(domain) = domain_of(rcpt)
                && !receiving.contains(&domain)
            {
                receiving.push(domain);
            }
        }
        let mut domains = receiving.clone();
        if let Some(domain) = &sender_domain
            && !domains.contains(domain)
        {
            domains.push(domain.clone());
        }
        let sender = self.tx.mail_from.clone().unwrap_or_default();
        let recipients = self.tx.rcpts.clone();
        for domain in domains {
            let Some(archive) = served.archives.get(&domain).cloned() else {
                continue;
            };
            // The archive already has the message when it was a recipient.
            if recipients.iter().any(|r| r.eq_ignore_ascii_case(&archive)) {
                continue;
            }
            let direction = match (
                sender_domain.as_deref() == Some(domain.as_str()),
                receiving.contains(&domain),
            ) {
                (true, true) => rmail_common::journal::Direction::Internal,
                (true, false) => rmail_common::journal::Direction::Outbound,
                _ => rmail_common::journal::Direction::Inbound,
            };
            let Some((local, archive_domain)) = archive.split_once('@') else {
                continue;
            };
            let (local, archive_domain) = (local.to_string(), archive_domain.to_string());
            let (root, data) = (mail_root.to_path_buf(), data.clone());
            let (of, sender, recipients) = (domain.clone(), sender.clone(), recipients.clone());
            // All of a domain's mail goes to this one account.
            let stored = self
                .store_blocking(&archive, report, false, move || {
                    let copy = rmail_common::journal::journal_copy(
                        &data,
                        direction,
                        &of,
                        &sender,
                        &recipients,
                    );
                    imap_state::deliver_message(&root, &archive_domain, &local, &copy)
                })
                .await;
            if stored.is_ok() {
                let facts = Facts {
                    via: Some(archive.clone()),
                    ..Default::default()
                };
                self.record("journaled", facts, None);
            }
            if let Err(error) = stored {
                session_log!(self, "error", "journal_failed", { "message_id": self.message_id, "error": format!("{domain} to {archive}: {error:#}") });
            }
        }
    }

    async fn look_up_served(&self) -> Result<Served> {
        let Some(db_path) = self.db_path.clone() else {
            return Ok(Served::default());
        };
        let (rcpts, sender) = (self.tx.rcpts.clone(), self.authenticated_user.clone());
        tokio::task::spawn_blocking(move || {
            Served::look_up(Path::new(&db_path), &rcpts, sender.as_deref())
        })
        .await?
    }

    /// Returns true when the message was stored. Mail kept in the account's
    /// own mailboxes (not quarantined, discarded or only forwarded) gets
    /// the vacation response and has any calendar invitation put in the
    /// schedule inbox.
    async fn deliver_local(
        &self,
        mail_root: &Path,
        rcpt: &str,
        local: &str,
        domain: &str,
        served: &Served,
        data: &Bytes,
        stored: &Bytes,
        quarantine: bool,
        auth: &AuthenticationResults,
        verified: &Verified,
        report: &mut DeliveryReport,
    ) -> bool {
        let dmarc = &auth.dmarc;
        let quota_bytes = served.quota(rcpt);
        if !quarantine
            && let Some(script) = served.scripts.get(rcpt)
            && let Some(outcome) = self
                .deliver_with_sieve(
                    mail_root,
                    rcpt,
                    local,
                    domain,
                    quota_bytes,
                    script,
                    data,
                    stored,
                    auth,
                    report,
                )
                .await
        {
            // No out-of-office reply for mail the script discarded or only
            // forwarded elsewhere.
            if outcome.kept {
                self.receive_itip(mail_root, rcpt, local, domain, data, verified)
                    .await;
                self.jmap_vacation(mail_root, rcpt, data, auth).await;
            }
            return outcome.stored;
        }
        let started = Instant::now();
        // Quarantined mail (a DMARC quarantine policy, a scanner verdict) is
        // filed in the account's Junk folder, where every client shows it.
        let folder = if quarantine { "Junk" } else { "INBOX" };
        let result = self
            .sieve_store(
                mail_root,
                domain,
                local,
                quota_bytes,
                folder,
                stored,
                Vec::new(),
                report,
            )
            .await;
        let stored = self
            .finish_local(
                mail_root,
                rcpt,
                folder,
                result,
                stored.len(),
                started,
                dmarc,
                report,
            )
            .await;
        if stored && !quarantine {
            self.receive_itip(mail_root, rcpt, local, domain, data, verified)
                .await;
            self.jmap_vacation(mail_root, rcpt, data, auth).await;
        }
        stored
    }

    /// Answer with the account's JMAP vacation response (RFC 8621 section
    /// 8) when it is on. It runs next to the account's own Sieve script and
    /// follows Sieve vacation's rules (RFC 5230): one reply per sender per
    /// week, none to lists, automated mail or the account itself.
    async fn jmap_vacation(
        &self,
        mail_root: &Path,
        rcpt: &str,
        data: &Bytes,
        auth: &AuthenticationResults,
    ) {
        let Some(db_path) = self.db_path.clone() else {
            return;
        };
        let account = rcpt.to_string();
        let Ok(Ok(response)) = tokio::task::spawn_blocking(move || {
            rmail_common::db::get_vacation_response(&db_path, &account)
        })
        .await
        else {
            return;
        };
        if !response.active_at(chrono::Utc::now().timestamp()) {
            return;
        }
        if response.contacts_only {
            // Only to senders in the account's address books: the envelope
            // sender, which the reply goes to.
            let sender = self.tx.mail_from.clone().unwrap_or_default();
            let (root, account) = (mail_root.to_path_buf(), rcpt.to_string());
            let known = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
                let (local, domain) = account
                    .split_once('@')
                    .ok_or_else(|| anyhow::anyhow!("invalid address"))?;
                let conn = rmail_common::jmap::store::open(&root, domain, local)?;
                rmail_common::dav::store::address_book_has(&conn, &sender)
            })
            .await;
            if !matches!(known, Ok(Ok(true))) {
                return;
            }
        }
        let text = response.text_body.clone().unwrap_or_default();
        let (reason, mime) = match &response.html_body {
            None => (text, false),
            Some(html) => {
                let boundary = format!("=_vacation_{:032x}", rand::random::<u128>());
                (
                    format!(
                        "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n\
                         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
                         Content-Transfer-Encoding: 8bit\r\n\r\n{text}\r\n\
                         --{boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\
                         Content-Transfer-Encoding: 8bit\r\n\r\n{html}\r\n--{boundary}--\r\n"
                    ),
                    true,
                )
            }
        };
        let vacation = rmail_sieve::Vacation {
            reason,
            subject: response.subject.clone(),
            from: None,
            days: 7,
            addresses: Vec::new(),
            mime,
            handle: Some("jmap-vacation-response".to_string()),
        };
        self.sieve_vacation(mail_root, rcpt, vacation, data, auth)
            .await;
    }

    /// Record the outcome of one local store in the delivery report, metrics
    /// and log. Returns true when the message was stored.
    pub(super) async fn finish_local(
        &self,
        mail_root: &Path,
        rcpt: &str,
        folder: &str,
        result: Result<Option<u64>>,
        bytes: usize,
        started: Instant,
        dmarc: &Option<String>,
        report: &mut DeliveryReport,
    ) -> bool {
        match result {
            Ok(uid) => {
                report.delivered(rcpt);
                metrics::inc_deliveries();
                metrics::add_delivered_bytes(bytes as u64);
                metrics::observe_delivery_latency_us(started.elapsed().as_micros() as u64);
                session_log!(self, "info", "delivered", { "message_id": self.message_id, "rcpt": rcpt, "folder": folder, "uid": uid, "bytes": bytes, "dmarc": dmarc });
                self.record_stored(rcpt, folder);
                if let Err(error) = increment_delivery_counter(mail_root).await {
                    session_log!(self, "warn", "delivery_counter_failed", { "error": error.to_string() });
                }
                true
            }
            Err(error) => {
                if error
                    .downcast_ref::<imap_state::StorageQuotaExceeded>()
                    .is_some()
                {
                    report.failed(rcpt, OVER_QUOTA);
                } else if error.is::<ShuttingDown>() {
                    report.failed(rcpt, SHUTTING_DOWN);
                }
                metrics::inc_failed_deliveries();
                session_log!(self, "error", "delivery_failed", { "message_id": self.message_id, "rcpt": rcpt, "folder": folder, "error": error.to_string() });
                // The outcome follows with the reply.
                let facts = Facts {
                    recipient: Some(rcpt.to_string()),
                    folder: Some(folder.to_string()),
                    ..Default::default()
                };
                self.record("store_failed", facts, Some(error.to_string()));
                false
            }
        }
    }

    fn record_stored(&self, rcpt: &str, folder: &str) {
        let junk = folder.eq_ignore_ascii_case("Junk");
        let reason = match &self.tx.junk_reason {
            Some(reason) if junk => Some(reason.clone()),
            _ if folder.eq_ignore_ascii_case("INBOX") => None,
            _ => Some("The recipient's filter rules chose this folder".to_string()),
        };
        let outcome = if junk {
            Outcome::Junk
        } else {
            Outcome::Delivered
        };
        let facts = Facts {
            folder: Some(folder.to_string()),
            ..Facts::of(rcpt, outcome)
        };
        self.record("stored", facts, reason);
    }

    /// Run the recipient's active Sieve script `source` and carry out its
    /// actions. `None` means that it is of no use, because it fails to parse
    /// or exceeds limits, and the caller should deliver to INBOX as usual, so
    /// mail is never lost to a broken filter.
    async fn deliver_with_sieve(
        &self,
        mail_root: &Path,
        rcpt: &str,
        local: &str,
        domain: &str,
        quota_bytes: Option<u64>,
        source: &str,
        data: &Bytes,
        filed: &Bytes,
        auth: &AuthenticationResults,
        report: &mut DeliveryReport,
    ) -> Option<SieveOutcome> {
        let dmarc = &auth.dmarc;
        use rmail_sieve::Action;

        let db = self.db_path.clone()?;
        let mail_from = self.tx.mail_from.as_deref().unwrap_or("");
        let filter = Filter {
            db: db.clone(),
            mail_root: mail_root.to_path_buf(),
            domain: domain.to_string(),
            local: local.to_string(),
            source: source.to_string(),
            mail_from: mail_from.to_string(),
            rcpt: rcpt.to_string(),
            given: self
                .tx
                .groups
                .iter()
                .filter(|group| group.targets.iter().any(|target| target == rcpt))
                .map(|group| group.given.clone())
                .collect(),
        };
        let started = Instant::now();
        let patience = filter::MAX_FILTERING.saturating_sub(report.filtering);
        let outcome = tokio::select! {
            outcome = filter.run(filed.clone(), patience) => outcome,
            () = self.shut_down(report) => {
                report.failed(rcpt, SHUTTING_DOWN);
                return Some(SieveOutcome {
                    stored: false,
                    kept: false,
                });
            }
        };
        report.filtering += started.elapsed();
        let (actions, tracked) = match outcome {
            Ok(outcome) => (outcome.actions, outcome.tracked),
            Err(error) => {
                let event = match error {
                    rmail_sieve::Error::Syntax { .. } => "sieve_script_invalid",
                    _ => "sieve_script_failed",
                };
                session_log!(self, "warn", event, { "rcpt": rcpt, "error": error.to_string() });
                return None;
            }
        };
        let (mut folders, mut redirects) = (Vec::new(), Vec::new());
        let (mut refusal, mut reply, mut discarded) = (None, None, false);
        // Redirecting to oneself is a keep, unless the script already keeps.
        let mut keeps = actions.iter().any(|action| match action {
            Action::Keep { .. } => true,
            Action::FileInto { folder, .. } => folder.eq_ignore_ascii_case("INBOX"),
            _ => false,
        });
        for action in actions {
            match action {
                Action::Keep { flags } => folders.push(("INBOX".to_string(), flags, None)),
                Action::FileInto {
                    folder,
                    flags,
                    special_use,
                } => folders.push((folder, flags, special_use)),
                Action::Redirect { address } if is_own_address(&address, rcpt) => {
                    if !keeps {
                        folders.push(("INBOX".to_string(), Vec::new(), None));
                        keeps = true;
                    }
                }
                Action::Redirect { address } => redirects.push(address),
                Action::Discard => discarded = true,
                Action::Reject { reason, extended } => refusal = Some((reason, extended)),
                Action::Vacation(vacation) => reply = Some(vacation),
            }
        }

        // The account's own copies come first. When there should be one and
        // none could be stored, nothing else is done: the client hears of
        // the failure and sends the message again, which would repeat a
        // redirect or a reply, and `discard` does not make up for it.
        let own_copies = !folders.is_empty();
        let mut kept = false;
        if own_copies {
            let started = Instant::now();
            let filing = self
                .sieve_file(
                    mail_root,
                    domain,
                    local,
                    quota_bytes,
                    filed,
                    folders,
                    report,
                )
                .await;
            let copies = match filing {
                Ok(filing) => {
                    for (folder, error) in filing.unused {
                        session_log!(self, "warn", "sieve_fileinto_failed", { "rcpt": rcpt, "folder": folder, "error": error });
                    }
                    filing
                        .stored
                        .into_iter()
                        .map(|(folder, uid)| (folder, Ok(Some(uid))))
                        .collect()
                }
                Err(error) => vec![("INBOX".to_string(), Err(error))],
            };
            for (folder, result) in copies {
                kept |= self
                    .finish_local(
                        mail_root,
                        rcpt,
                        &folder,
                        result,
                        filed.len(),
                        started,
                        dmarc,
                        report,
                    )
                    .await;
            }
        }
        if own_copies && !kept {
            if !redirects.is_empty() {
                report.postponed.push((rcpt.to_string(), redirects));
            }
            return Some(SieveOutcome {
                stored: false,
                kept: false,
            });
        }

        let sent = self
            .sieve_redirect(mail_root, rcpt, &redirects, data, auth)
            .await;
        // A redirect that did not happen keeps the message instead, unless
        // the account has it already (RFC 5228 section 2.10.6).
        if sent < redirects.len() && !kept {
            let started = Instant::now();
            let result = self
                .sieve_store(
                    mail_root,
                    domain,
                    local,
                    quota_bytes,
                    "INBOX",
                    filed,
                    Vec::new(),
                    report,
                )
                .await;
            kept = self
                .finish_local(
                    mail_root,
                    rcpt,
                    "INBOX",
                    result,
                    filed.len(),
                    started,
                    dmarc,
                    report,
                )
                .await;
            if !kept {
                return Some(SieveOutcome {
                    stored: false,
                    kept: false,
                });
            }
        }
        if discarded {
            session_log!(self, "info", "sieve_discarded", { "message_id": self.message_id, "rcpt": rcpt });
        }
        if !kept && sent > 0 {
            self.record("passed_on", Facts::of(rcpt, Outcome::Forwarded), None);
        } else if !kept && discarded {
            self.record("discarded", Facts::of(rcpt, Outcome::Discarded), None);
        }
        let stored = kept || discarded || sent > 0;
        if stored {
            report.delivered(rcpt);
        }
        if let Some((reason, extended)) = refusal {
            session_log!(self, "info", "sieve_rejected", { "message_id": self.message_id, "rcpt": rcpt });
            report.failed(rcpt, REFUSED);
            let facts = Facts {
                recipient: Some(rcpt.to_string()),
                ..Default::default()
            };
            // The reply that gives the script's reason is a step of its own.
            // When there is none, the reason is only in the report.
            self.record("rejected_by_filter", facts, None);
            report.refusals.push(Refusal {
                rcpt: rcpt.to_string(),
                reason,
                extended,
            });
        }
        if let Some(vacation) = reply {
            self.sieve_vacation(mail_root, rcpt, vacation, filed, auth)
                .await;
        }
        // Not when nothing worked or the message was refused: it may come
        // again, and is no duplicate then.
        if stored
            && !tracked.is_empty()
            && let Err(error) = filter::remember(db, rcpt.to_string(), tracked).await
        {
            session_log!(self, "error", "sieve_duplicate_failed", { "rcpt": rcpt, "error": format!("{error:#}") });
        }
        Some(SieveOutcome { stored, kept })
    }

    /// Send the message on to each of `addresses`. Returns how many it went
    /// to.
    async fn sieve_redirect(
        &self,
        mail_root: &Path,
        rcpt: &str,
        addresses: &[String],
        data: &Bytes,
        auth: &AuthenticationResults,
    ) -> usize {
        if addresses.is_empty() {
            return 0;
        }
        if trace_headers::forwarded_before(data, rcpt, crate::srs_key()) {
            session_log!(self, "warn", "forwarding_loop", { "message_id": self.message_id, "rcpt": rcpt, "to": addresses });
            for address in addresses {
                let facts = Facts {
                    recipient: Some(address.clone()),
                    via: Some(rcpt.to_string()),
                    ..Default::default()
                };
                let reason = "It was passed on for this account before and came back";
                self.record("not_forwarded", facts, Some(reason.to_string()));
            }
            return 0;
        }
        let mut allowed = Vec::with_capacity(addresses.len());
        for address in addresses {
            let Some(status) = self.held_back(data, auth, address).await else {
                allowed.push(address);
                continue;
            };
            let facts = Facts {
                recipient: Some(address.clone()),
                via: Some(rcpt.to_string()),
                ..Default::default()
            };
            let reason = match status {
                NOT_PASSED_ON => {
                    "Neither DKIM nor SPF shows that the message is from the domain in its From address"
                }
                _ => "DNS did not answer, so it is not known where the message is from",
            };
            self.record("not_forwarded", facts, Some(reason.to_string()));
        }
        if allowed.is_empty() {
            return 0;
        }
        // Redirected mail is forwarded mail: ARC-seal it like an alias.
        let sealed = match self.arc_seal(data).await {
            Ok(sealed) => sealed,
            Err(error) => {
                session_log!(self, "error", "arc_seal_failed", { "message_id": self.message_id, "rcpt": rcpt, "error": format!("{error:#}") });
                return 0;
            }
        };
        let marker = trace_headers::forwarded_marker(data, rcpt, crate::srs_key());
        let body = [marker.as_bytes(), sealed.as_slice()].concat();
        let sign_as = self.sign_as(auth);
        let mut sent = 0;
        for address in allowed {
            session_log!(self, "info", "sieve_redirect", { "message_id": self.message_id, "rcpt": rcpt, "to": address });
            if self
                .queue_remote(
                    mail_root,
                    address,
                    body.clone(),
                    Some(rcpt),
                    sign_as.clone(),
                )
                .await
            {
                sent += 1;
            }
        }
        sent
    }

    /// Store the message in `folder`, off the async workers: this syncs the
    /// file and the database, and may wait for another session's write.
    pub(super) async fn sieve_store(
        &self,
        mail_root: &Path,
        domain: &str,
        local: &str,
        quota_bytes: Option<u64>,
        folder: &str,
        data: &Bytes,
        flags: Vec<String>,
        report: &mut DeliveryReport,
    ) -> Result<Option<u64>> {
        let account = format!("{local}@{domain}");
        let (root, domain, local) = (
            mail_root.to_path_buf(),
            domain.to_string(),
            local.to_string(),
        );
        let (folder, data) = (folder.to_string(), data.clone());
        self.store_blocking(&account, report, true, move || {
            imap_state::set_storage_quota(&root, &domain, &local, quota_bytes)?;
            let (_uidvalidity, uid) =
                imap_state::deliver_message_to(&root, &domain, &local, &folder, &data, flags)?;
            Ok(Some(uid))
        })
        .await
    }

    /// Store the copies a script asks for, creating the folders `fileinto`
    /// names, all in one turn: other messages would come between the copies
    /// and the last ones wait too long. When not all of them can be stored,
    /// none is, but one in the inbox: the message is there for its reader,
    /// and an error means that nothing was stored, so that the client can
    /// send it again without repeating a copy.
    async fn sieve_file(
        &self,
        mail_root: &Path,
        domain: &str,
        local: &str,
        quota_bytes: Option<u64>,
        data: &Bytes,
        copies: Vec<Copy>,
        report: &mut DeliveryReport,
    ) -> Result<Filing> {
        let account = format!("{local}@{domain}");
        let (root, domain, local) = (
            mail_root.to_path_buf(),
            domain.to_string(),
            local.to_string(),
        );
        let data = data.clone();
        self.store_blocking(&account, report, true, move || {
            imap_state::set_storage_quota(&root, &domain, &local, quota_bytes)?;
            let inbox = copies
                .iter()
                .find(|(folder, ..)| folder.eq_ignore_ascii_case("INBOX"))
                .or(copies.first())
                .map(|(_, flags, _)| ("INBOX".to_string(), flags.clone()))
                .unwrap_or_default();
            let mut unused = Vec::new();
            let mut folders: Vec<(String, Vec<String>)> = Vec::new();
            for (folder, flags, special_use) in copies {
                let copy = if folder.eq_ignore_ascii_case("INBOX") {
                    inbox.clone()
                } else {
                    let special_use = special_use.as_deref();
                    match filter::ensure_folder(&root, &domain, &local, &folder, special_use) {
                        Ok(()) => (folder, flags),
                        // RFC 5228 section 4.1.
                        Err(error) => {
                            unused.push((folder, format!("{error:#}")));
                            inbox.clone()
                        }
                    }
                };
                // One copy in the inbox is enough.
                if !folders.iter().any(|(folder, _)| *folder == copy.0) {
                    folders.push(copy);
                }
            }
            let store = |folders: Vec<(String, Vec<String>)>| {
                let names: Vec<String> = folders.iter().map(|(name, _)| name.clone()).collect();
                let uids = imap_state::deliver_copies(&root, &domain, &local, folders, &data)?;
                anyhow::Ok(names.into_iter().zip(uids).collect::<Vec<_>>())
            };
            let only_inbox = folders.len() == 1 && folders[0].0 == inbox.0;
            let names: Vec<String> = folders.iter().map(|(name, _)| name.clone()).collect();
            let stored = match store(folders) {
                Err(error) if !only_inbox => {
                    let stored = store(vec![inbox])?;
                    let folders = names.into_iter().filter(|name| *name != stored[0].0);
                    unused.extend(folders.map(|name| (name, format!("{error:#}"))));
                    stored
                }
                stored => stored?,
            };
            Ok(Filing { stored, unused })
        })
        .await
    }

    /// Run a write to `account`'s mailboxes on a blocking thread, when it is
    /// the account's turn and one of [`MAX_CONCURRENT_STORES`] is free. With
    /// `until_shutdown` the wait ends when the server is to stop.
    async fn store_blocking<T: Send + 'static>(
        &self,
        account: &str,
        report: &mut DeliveryReport,
        until_shutdown: bool,
        write: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let patience = MAX_STORE_WAIT.saturating_sub(report.waiting);
        let sessions = self.security.smtp_max_concurrent_sessions / 4;
        let started = Instant::now();
        let turn = async {
            let turn = ACCOUNT_STORES
                .take(account, patience, sessions.max(1))
                .await?;
            Some((turn, STORES.acquire().await.ok()?))
        };
        let turn = tokio::select! {
            // A turn that is free is taken even then.
            biased;
            turn = tokio::time::timeout(patience, turn) => turn,
            () = self.shut_down(report), if until_shutdown => return Err(ShuttingDown.into()),
        };
        report.waiting += started.elapsed();
        let Ok(Some(turn)) = turn else {
            return Err(StoreBusy.into());
        };
        tokio::task::spawn_blocking(move || {
            // Held by the write itself: it goes on when the session is
            // dropped.
            let _turn = turn;
            write()
        })
        .await?
    }

    /// Returns when the server is to stop and the client can be told to come
    /// back. Not when others have the message and its sender would hear that
    /// it failed for good: that one waits on, for as long as the server does.
    async fn shut_down(&self, report: &DeliveryReport) {
        let mut shutdown = match &self.shutdown {
            Some(shutdown)
                if self.service == SmtpService::Lmtp
                    || report.untold
                    || report.comes_again()
                    || !report.any_accepted() =>
            {
                shutdown.clone()
            }
            _ => return std::future::pending().await,
        };
        if shutdown.wait_for(|stop| *stop).await.is_err() {
            std::future::pending().await
        }
    }

    /// Send a vacation auto-reply at most once per sender and period.
    async fn sieve_vacation(
        &self,
        mail_root: &Path,
        rcpt: &str,
        vacation: rmail_sieve::Vacation,
        data: &Bytes,
        auth: &AuthenticationResults,
    ) {
        // The reply goes to the envelope sender, like a failure report.
        if !self.sender_can_be_told(auth) {
            return;
        }
        let Some(db_path) = self.db_path.clone() else {
            return;
        };
        let mail_from = self.tx.mail_from.clone().unwrap_or_default();
        let (root, account, data) = (mail_root.to_path_buf(), rcpt.to_string(), data.clone());
        let (options, link) = self.linked(Default::default());
        // Off the async workers: the message is read once more, and both
        // its header and the script's addresses can be long.
        let sent = tokio::task::spawn_blocking(move || -> Result<Option<(String, PathBuf)>> {
            let message = rmail_sieve::Message::new(&data, &mail_from, &account);
            let Some(target) = vacation
                .reply_target(&message)
                .filter(|target| !is_own_address(target, &account))
            else {
                return Ok(None);
            };
            let key = vacation.dedupe_key();
            if !db::vacation_claim_reply(&db_path, &account, &target, &key, vacation.days)? {
                return Ok(None);
            }
            let now = chrono::Utc::now();
            let id = format!(
                "<{:x}.{:x}@{}>",
                now.timestamp_micros(),
                rand::random::<u32>(),
                crate::server_hostname()
            );
            let reply = vacation.build_reply(&message, &account, &target, &now.to_rfc2822(), &id);
            // Auto-replies use the null reverse-path so they can never
            // bounce back.
            let file = rmail_common::outbound::queue_outbound_with_options(
                &root, &target, &reply, None, options,
            )?;
            Ok(Some((target, file)))
        })
        .await;
        match sent {
            Ok(Ok(None)) => {}
            Ok(Ok(Some((target, file)))) => {
                record_linked(link, &target, &file, Some(rcpt));
                session_log!(self, "info", "sieve_vacation_sent", { "rcpt": rcpt, "to": target });
            }
            Ok(Err(error)) => {
                session_log!(self, "error", "sieve_vacation_failed", { "rcpt": rcpt, "error": format!("{error:#}") });
            }
            Err(error) => {
                session_log!(self, "error", "sieve_vacation_failed", { "rcpt": rcpt, "error": error.to_string() });
            }
        }
    }

    /// DSN SUCCESS notification for each address that asked for one and led
    /// to this account.
    fn notify_success(&self, mail_root: &Path, rcpt: &str) {
        let Some(sender) = self.tx.mail_from.as_deref() else {
            return;
        };
        for group in &self.tx.groups {
            if !group.targets.iter().any(|target| target == rcpt) {
                continue;
            }
            let (options, link) = self.linked(Default::default());
            match queue_local_success_notification(mail_root, sender, rcpt, &group.dsn, options) {
                Ok(Some(file)) => record_linked(link, sender, &file, None),
                Ok(None) => {}
                Err(error) => {
                    session_log!(self, "error", "dsn_queue_failed", { "message_id": self.message_id, "rcpt": rcpt, "error": error.to_string() });
                }
            }
        }
    }

    /// The message as it is forwarded: fit for the next hop, and with an ARC
    /// set recording how it authenticated on arrival.
    async fn arc_seal(&self, data: &Bytes) -> Result<Vec<u8>> {
        let outgoing = if self.tx.body == crate::protocol::MailBody::BinaryMime {
            Cow::Borrowed(data.as_ref())
        } else {
            relay_form::for_next_hop(data, self.tx.smtp_utf8)
        };
        let peer_ip = self
            .peer
            .map(|address| address.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let sealed = rmail_common::mail_auth::seal_forwarded(
            self.db_path.as_deref().map(Path::new),
            data,
            &outgoing,
            peer_ip,
            self.helo_name.as_deref().unwrap_or("unknown"),
            "localhost",
            self.tx.mail_from.as_deref(),
        )
        .await?;
        Ok(sealed.into_owned())
    }

    /// The domain this server signs the message for when it is sent on: the
    /// envelope sender's, if they signed in or the message arrived with a
    /// proof that it is from there. Anybody can write a domain hosted here into a
    /// message, and forwarding it does not make it ours.
    fn sign_as(&self, auth: &AuthenticationResults) -> Option<SignAs> {
        let sender = self.tx.mail_from.as_deref()?;
        if self.authenticated_user.is_some() {
            return SignAs::own(sender);
        }
        auth.prove_sender(sender)
            .then(|| SignAs::proved(sender))
            .flatten()
    }

    /// How much this service can say about where the message comes from.
    pub(super) fn authentication_scope(&self) -> AuthenticationScope {
        match self.service {
            SmtpService::Lmtp => AuthenticationScope::HandedOver,
            _ => AuthenticationScope::Direct,
        }
    }

    /// Queue the message for a recipient elsewhere. `via` is the address that
    /// forwards it there.
    async fn queue_remote(
        &self,
        mail_root: &Path,
        rcpt: &str,
        body: Vec<u8>,
        via: Option<&str>,
        sign_as: Option<SignAs>,
    ) -> bool {
        let bytes = body.len();
        let options = rmail_common::outbound::QueueOptions {
            require_tls: self.tx.require_tls,
            tracking_id: self.message_id.clone(),
            dsn: self
                .recipient_dsn
                .get(rcpt)
                .filter(|(generation, _)| *generation == self.generation)
                .map(|(_, options)| options.clone())
                .unwrap_or_default(),
            mt_priority: self.tx.mt_priority,
            deliver_by: self.tx.deliver_by,
            unverified_sender: self.authenticated_user.is_none(),
            sign_as,
        };
        let mail_root = mail_root.to_path_buf();
        let recipient = rcpt.to_string();
        let sender = self.tx.mail_from.clone();
        let srs_domain = via
            .is_some()
            .then(|| self.security.srs_domain.trim().to_ascii_lowercase())
            .filter(|domain| !domain.is_empty());
        let db_path = self.db_path.clone();
        // Made first: the message can be sent before this goes on.
        let mut event = self.step(
            "queued",
            Facts {
                via: via.map(str::to_string),
                ..Facts::of(rcpt, Outcome::Waiting)
            },
            None,
        );
        let queued = tokio::task::spawn_blocking(move || {
            let sender = match (sender, srs_domain, db_path) {
                (Some(sender), Some(srs_domain), Some(db_path)) if !sender.is_empty() => {
                    srs_sender(&db_path, &sender, &srs_domain)?
                }
                (sender, _, _) => sender,
            };
            rmail_common::outbound::queue_outbound_with_options(
                &mail_root,
                &recipient,
                &body,
                sender.as_deref(),
                options,
            )
        })
        .await;
        match queued {
            Ok(Ok(path)) => {
                session_log!(self, "info", "queued_outbound", { "message_id": self.message_id, "rcpt": rcpt, "queue_file": path.file_name().map(|name| name.to_string_lossy().into_owned()), "bytes": bytes });
                if let Some(facts) = event.facts.as_mut() {
                    facts.queue_file = queue_file(&path);
                }
                emit_tracking(event);
                true
            }
            Ok(Err(error)) => {
                session_log!(self, "error", "queue_outbound_failed", { "message_id": self.message_id, "rcpt": rcpt, "error": error.to_string() });
                false
            }
            Err(error) => {
                session_log!(self, "error", "queue_outbound_failed", { "message_id": self.message_id, "rcpt": rcpt, "error": error.to_string() });
                false
            }
        }
    }
}

/// Whether storing `size` more bytes would take `mailbox` over its quota.
fn out_of_space(db_path: &str, mail_root: &Path, mailbox: &db::Mailbox, size: u64) -> Result<bool> {
    let Some(limit) = mailbox.quota_bytes else {
        return Ok(false);
    };
    let Some((local, domain)) = mailbox.address.split_once('@') else {
        return Ok(false);
    };
    if db::get_active_sieve_script(db_path, &mailbox.address)?
        .is_some_and(|script| script.to_ascii_lowercase().contains("redirect"))
    {
        return Ok(false);
    }
    let (used, _) = imap_state::storage_quota(mail_root, domain, local)?;
    Ok(used >= limit || used.saturating_add(size) > limit)
}

/// Mailbox writes that may run at once. Tokio's blocking threads also serve
/// DNS, file and database work, so a burst of deliveries must not take them
/// all; the rest wait here without holding a thread.
const MAX_CONCURRENT_STORES: usize = 64;
static STORES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_CONCURRENT_STORES);

/// Writes to one account's mailboxes. They exclude each other anyway, so more
/// at once would only fill the places others need and run into SQLite's
/// timeouts.
pub(crate) static ACCOUNT_STORES: LazyLock<Turns> = LazyLock::new(|| Turns::new(1));

/// How long a message may wait to be written to its recipients' mailboxes,
/// all in all. Clients wait ten minutes for the reply (RFC 5321 section
/// 4.5.3.2.6) and then send the message again to everyone. Filtering takes up
/// to two of them; three are left for the scanner, DNS and the writes.
const MAX_STORE_WAIT: Duration = Duration::from_secs(300);

/// The account has too many messages waiting, or this one waited too long.
/// The client is told to come back.
#[derive(Debug)]
struct StoreBusy;

impl std::fmt::Display for StoreBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("too many messages wait to be stored")
    }
}

impl std::error::Error for StoreBusy {}

/// The server is to stop and the message still waited to be stored.
#[derive(Debug)]
struct ShuttingDown;

impl std::fmt::Display for ShuttingDown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server is shutting down")
    }
}

impl std::error::Error for ShuttingDown {}

/// A copy a script asks for: the folder, its flags, and the special use the
/// folder gets when it is created.
type Copy = (String, Vec<String>, Option<String>);

/// Where a script's copies went.
struct Filing {
    /// Folders and UIDs.
    stored: Vec<(String, u64)>,
    /// Folders that could not be used, and why.
    unused: Vec<(String, String)>,
}

/// True when `address` names the recipient itself. Recipients are already
/// canonical (ASCII domain), so `address` is compared in that form too.
fn is_own_address(address: &str, rcpt: &str) -> bool {
    address.eq_ignore_ascii_case(rcpt)
        || rmail_common::domain::canonicalize_mailbox_address(address)
            .is_ok_and(|address| address.eq_ignore_ascii_case(rcpt))
}

/// Increment the on-disk delivered-message counter shown in the admin UI.
/// Written via a temporary file so concurrent writers never corrupt it.
async fn increment_delivery_counter(mail_root: &Path) -> Result<()> {
    let path = rmail_common::runtime::delivered_count_path(mail_root);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let count = tokio::fs::read_to_string(&path)
        .await
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, count.to_string()).await?;
    tokio::fs::rename(&tmp, &path).await?;
    Ok(())
}

/// The envelope sender for forwarding mail from `sender` (SRS). Senders in
/// hosted domains are kept: their SPF already covers this server.
fn srs_sender(db_path: &str, sender: &str, srs_domain: &str) -> anyhow::Result<Option<String>> {
    let domain = sender.rsplit_once('@').map_or("", |(_, domain)| domain);
    let hosted = rmail_common::db::local_domains(db_path)?
        .iter()
        .any(|local| local.eq_ignore_ascii_case(domain));
    if hosted {
        return Ok(Some(sender.to_string()));
    }
    rmail_common::srs::forward(sender, srs_domain, crate::srs_key()).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever the order of the targets behind an address.
    #[test]
    fn one_status_speaks_for_all_targets_of_an_address() {
        for (statuses, expected, partly) in [
            (&[DELIVERED, MAIL_LOOP][..], DELIVERED, false),
            (&[MAIL_LOOP, MAIL_LOOP], MAIL_LOOP, false),
            (&[MAIL_LOOP, REFUSED], REFUSED, true),
            (&[MAIL_LOOP, REFUSED, DELIVERED], REFUSED, true),
            (&[MAIL_LOOP, OVER_QUOTA], OVER_QUOTA, true),
            (&[MAIL_LOOP, REFUSED, OVER_QUOTA], OVER_QUOTA, true),
            (&[REFUSED, OVER_QUOTA], OVER_QUOTA, false),
            (&[DELIVERED, TEMPORARY_FAILURE], TEMPORARY_FAILURE, true),
            (&[DELIVERED, NOT_PASSED_ON], DELIVERED, false),
            (&[MAIL_LOOP, DELIVERED, NOT_PASSED_ON], DELIVERED, false),
            (&[NOT_PASSED_ON, NOT_PASSED_ON], NOT_PASSED_ON, false),
            (&[NOT_PASSED_ON, OVER_QUOTA], OVER_QUOTA, false),
            (&[DELIVERED, NOT_PASSED_ON_YET], NOT_PASSED_ON_YET, true),
        ] {
            for start in 0..statuses.len() {
                let targets: Vec<String> = (0..statuses.len()).map(|n| format!("t{n}@x")).collect();
                let mut report = DeliveryReport::new(&targets);
                for (n, target) in targets.iter().enumerate() {
                    report
                        .status
                        .insert(target.clone(), statuses[(start + n) % statuses.len()]);
                }
                let group = RecipientGroup {
                    given: "a@x".to_string(),
                    targets,
                    dsn: Default::default(),
                };
                assert_eq!(report.group_status(&group), expected, "{statuses:?}");
                assert_eq!(report.partly_reached(&group), partly, "{statuses:?}");
            }
        }
    }
}
