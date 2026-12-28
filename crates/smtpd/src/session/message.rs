//! DATA and BDAT: reading the message, content checks, scanning, sender
//! authentication (SPF/DKIM/DMARC/ARC) and the final reply.

use anyhow::Result;
use bytes::Bytes;
use rmail_common::config::ScannerFailureAction;
use rmail_common::draft_protection;
use rmail_common::mail_auth::AuthenticationResults;
use rmail_common::message_trace::{Facts, Outcome};
use rmail_common::metrics;
use rmail_common::scanner::{ScanAction, ScanEnvelope};
use rmail_common::trace_headers;
use rmail_common::urlauth::{self, Refusal, Requester};
use tokio::io::AsyncWriteExt;

use super::delivery::{DeliveryReport, OVER_QUOTA, REFUSED};
use super::{Flow, Session, SmtpReader, reply, send, session_log};
use crate::data::{
    ChunkRead, ContentLimits, DataReadResult, Pace, discard_chunk, read_chunk, read_smtp_data,
    received_header, valid_text_message_form,
};
use crate::limits::record_submission_message;
use crate::protocol::{self, Announced, MailBody};
use crate::{MAX_DATA_LINE_BYTES, SmtpService};

const NO_MEMORY: &str = "452 4.3.1 Too many large messages are being received, try again later";

/// A mail app sent a draft that webmail was to sign or encrypt.
const NOT_PROTECTED: &str = "554 5.7.1 This draft is to be signed or encrypted, as chosen in webmail: send it from there, or choose \"Not signed\" there first";

/// How the client sends (part of) the message.
pub(super) enum Chunk<'a> {
    Data,
    /// BDAT arguments (RFC 3030).
    Bdat(&'a str),
    /// BURL arguments (RFC 4468).
    Burl(&'a str),
}

/// The header a message may have; the limits Gmail has. Sieve scripts read
/// twice as much, which leaves room for what is added here: a header they
/// cannot read would get past the filters of every account.
const MAX_HEADER_BYTES: usize = 500 * 1024;
const MAX_HEADER_FIELDS: usize = 5_000;

fn header_too_large(data: &[u8]) -> bool {
    trace_headers::header_len(data) > MAX_HEADER_BYTES
        || trace_headers::fields(data).nth(MAX_HEADER_FIELDS).is_some()
}

async fn chunk_timeout(reader: &mut SmtpReader) -> Result<Flow> {
    let _ = send(reader, b"421 4.4.2 Timeout while reading BDAT chunk\r\n").await;
    Ok(Flow::Close)
}

impl Session {
    /// DATA, or one BDAT or BURL chunk. BDAT and BURL chunks may be mixed;
    /// the message is complete after the one marked LAST.
    pub(super) async fn message(
        &mut self,
        reader: &mut SmtpReader,
        chunk: Chunk<'_>,
    ) -> Result<Flow> {
        if matches!(chunk, Chunk::Burl(_)) && !self.burl_available() {
            return reply(
                reader,
                b"502 5.5.1 BURL requires authenticated submission\r\n",
            )
            .await;
        }
        if self.tx.rcpts.is_empty() {
            let refusal = b"503 5.5.1 RCPT required before DATA\r\n";
            return match chunk {
                Chunk::Bdat(args) => {
                    self.refuse_line(reader, format!("BDAT {args}\r\n").as_bytes(), refusal)
                        .await
                }
                _ => reply(reader, refusal).await,
            };
        }
        let incoming = match chunk {
            Chunk::Data => {
                if self.tx.bdat_started {
                    return reply(reader, b"503 5.5.1 DATA not permitted after BDAT\r\n").await;
                }
                if self.tx.body == MailBody::BinaryMime {
                    return reply(reader, b"503 5.5.1 BODY=BINARYMIME requires BDAT\r\n").await;
                }
                session_log!(self, "debug", "data_started", { "recipient_count": self.tx.rcpts.len() });
                send(reader, b"354 End data with <CR><LF>.<CR><LF>\r\n").await?;
                let limits = self.content_limits();
                read_smtp_data(reader, limits, &mut self.tx.memory).await?
            }
            Chunk::Bdat(args) => match self.bdat_chunk(reader, args).await? {
                Intake::Message(incoming) => incoming,
                Intake::Handled(flow) => return Ok(flow),
            },
            Chunk::Burl(args) => match self.burl_chunk(reader, args).await? {
                Intake::Message(incoming) => incoming,
                Intake::Handled(flow) => return Ok(flow),
            },
        };

        // As it came: what is added below is not the sender's doing.
        let large_header =
            matches!(&incoming, DataReadResult::Complete(data) if header_too_large(data));
        let mut data = match incoming {
            DataReadResult::Complete(_) if large_header && self.service != SmtpService::Lmtp => {
                return self
                    .fail_message(reader, "552 5.3.4 Message header is too large")
                    .await;
            }
            DataReadResult::Complete(data) => match self.check_content(data) {
                Ok(data) => data,
                Err(status) => return self.fail_message(reader, status).await,
            },
            DataReadResult::TooLarge => {
                return self
                    .fail_message(reader, "552 5.3.4 Message size exceeds fixed maximum")
                    .await;
            }
            DataReadResult::NoMemory => {
                session_log!(self, "warn", "message_memory_exhausted", { "message_id": self.message_id });
                return self.fail_message(reader, NO_MEMORY).await;
            }
            DataReadResult::LineTooLong => {
                return self
                    .fail_message(reader, "500 5.5.2 Line too long in data")
                    .await;
            }
            DataReadResult::InvalidLineEnding => {
                return self
                    .fail_message(reader, "554 5.6.0 DATA lines must end with CRLF")
                    .await;
            }
            DataReadResult::AmbiguousTerminator => {
                // The bytes after a non-canonical end-of-data sequence may be
                // a smuggled transaction; never parse them as commands.
                session_log!(self, "warn", "data_ambiguous_terminator", { "message_id": self.message_id });
                let status = "554 5.5.2 Bare CR or LF in end-of-data sequence; closing connection";
                self.record_refusal(status);
                self.complete_message(reader, status).await?;
                self.abort_transaction();
                return Ok(Flow::Close);
            }
            DataReadResult::Timeout => {
                let writer = reader.get_mut();
                let _ = writer.write_all(b"421 4.4.2 Timeout\r\n").await;
                let _ = writer.flush().await;
                return Ok(Flow::Close);
            }
            DataReadResult::Eof => return Ok(Flow::Close),
        };

        // Sending it can take the client as long as it likes.
        if self.signed_out(reader).await? {
            return Ok(Flow::Close);
        }

        self.record_content(&data);

        if self.submitting() {
            self.read_aliases().await;
        }
        // Whatever the settings allow, nobody can answer to that.
        if self.submitting() && rmail_common::mail_auth::names_unknown_sender(&data) {
            return self
                .fail_message(
                    reader,
                    "553 5.7.1 The draft does not say who it is from: choose a From address first",
                )
                .await;
        }
        if self.submitting()
            && self.security.submission_require_from_alignment
            && !(self.authenticated_user.is_some()
                && rmail_common::mail_auth::submission_from_matches(&data, &self.sender_addresses))
        {
            let status =
                self.sender_refusal("553 5.7.1 From address not owned by authenticated user");
            self.record_refusal(status);
            send(reader, format!("{status}\r\n").as_bytes()).await?;
            self.abort_transaction();
            return Ok(Flow::Continue);
        }

        // RFC 4865: a held message is submitted again, as its sender, when
        // its release time comes; scanning and delivery happen then.
        if let Some(release_at) = self.tx.release_at {
            return self.hold_message(reader, data, release_at).await;
        }

        // Over LMTP this site's relay took the message already, and refusing
        // it would only make the relay send a bounce.
        let mut quarantine = self.service == SmtpService::Lmtp
            && (large_header || trace_headers::from_count(&data) > 1);
        if quarantine {
            self.tx.junk_reason =
                Some("The header is too large or names more than one author".to_string());
        }
        if self.security.scanners_enabled() {
            match self.scan(data.clone()).await {
                Scan::Deliver(scanned) => data = scanned,
                Scan::Quarantine(scanned, reason) => {
                    data = scanned;
                    quarantine = true;
                    self.tx.junk_reason = Some(reason);
                }
                Scan::Reject(status) => return self.fail_message(reader, status).await,
                Scan::Accept => {}
            }
        }

        metrics::add_bytes_received(data.len() as u64);
        session_log!(self, "info", "message_received", { "message_id": self.message_id, "bytes": data.len(), "recipient_count": self.tx.rcpts.len() });
        let auth = self.authenticate_sender(&data).await;
        if self.is_inbound() {
            self.report_dmarc(&auth, &data).await;
        }
        match self.dmarc_action(&auth) {
            DmarcAction::Deliver => {}
            DmarcAction::Junk => {
                quarantine = true;
                self.tx.junk_reason.get_or_insert(dmarc_reason(&auth));
            }
            DmarcAction::Defer => {
                session_log!(self, "info", "message_deferred_by_dmarc", { "message_id": self.message_id, "spf": auth.spf, "dkim": auth.dkim });
                return self
                    .fail_message(
                        reader,
                        "451 4.7.1 DNS failure while checking the sender's DMARC policy",
                    )
                    .await;
            }
            DmarcAction::Reject => {
                return self
                    .fail_message(reader, "554 5.7.1 Message rejected by DMARC policy")
                    .await;
            }
        }

        let verified = self.itip_sender(&data, &auth);
        // With several recipients the message may reach some and not others.
        // The sender is told about those, but one that must not be told
        // would lose the message: then a recipient with no room is found out
        // first, while the client can still keep it. An alias that reaches
        // someone is no reason to hold everyone's mail back.
        if self.service != SmtpService::Lmtp
            && self.tx.rcpts.len() > 1
            && !self.sender_can_be_told(&auth)
        {
            let mailboxes = self.full_mailboxes(&self.tx.rcpts, data.len() as u64).await;
            let full = |target: &String| {
                mailboxes
                    .iter()
                    .any(|(mailbox, full)| *full && mailbox == target)
            };
            if self
                .tx
                .groups
                .iter()
                .any(|group| group.targets.iter().all(full))
            {
                return self.fail_message(reader, OVER_QUOTA).await;
            }
        }
        let report = self.deliver(&data, quarantine, &auth, &verified).await;
        // Feedback loop reports are recorded only once delivered, and not
        // when the scanner quarantined them.
        if report.accepted() && !quarantine {
            self.record_feedback(&data, &auth).await;
            self.record_dmarc_report(&data, &auth).await;
        }
        if report.accepted() && self.service != SmtpService::Lmtp {
            self.report_failures(&data, &auth, &report).await;
        }
        self.finish_message(reader, &report).await?;
        self.reset_transaction();
        if report.cut_short() {
            return Ok(Flow::Close);
        }
        Ok(Flow::Continue)
    }

    /// Answer a command line that is refused. RFC 3030 section 4.2: the octets
    /// of a refused BDAT chunk are already on the wire, so they are read past
    /// before the reply and never parsed as commands. The session ends when
    /// that is not possible: the client stopped sending, or the chunk has no
    /// size or an absurd one.
    pub(super) async fn refuse_line(
        &mut self,
        reader: &mut SmtpReader,
        line: &[u8],
        refusal: &[u8],
    ) -> Result<Flow> {
        match protocol::announced_chunk(line) {
            Announced::Nothing => {}
            Announced::Chunk(size) if self.can_discard(size) => {
                if !discard_chunk(reader, size).await? {
                    return chunk_timeout(reader).await;
                }
            }
            Announced::Chunk(_) | Announced::Unknown => {
                send(reader, refusal).await?;
                return Ok(Flow::Close);
            }
        }
        reply(reader, refusal).await
    }

    /// Whether a chunk is small enough to read past it. A client that did not
    /// look at the size limit still gets a proper answer.
    fn can_discard(&self, size: usize) -> bool {
        size <= self.security.max_message_bytes.saturating_mul(4)
    }

    /// Read one BDAT chunk; the message is complete after the LAST chunk.
    async fn bdat_chunk(&mut self, reader: &mut SmtpReader, args: &str) -> Result<Intake> {
        let Some(chunk) = protocol::parse_bdat_args(args) else {
            // Without this chunk the message would not be the client's.
            self.abort_transaction();
            let line = format!("BDAT {args}\r\n");
            let refusal = b"501 5.5.2 Syntax: BDAT chunk-size [LAST]\r\n";
            return Ok(Intake::Handled(
                self.refuse_line(reader, line.as_bytes(), refusal).await?,
            ));
        };
        self.tx.bdat_started = true;
        let retain = self
            .tx
            .bdat_buffer
            .len()
            .checked_add(chunk.size)
            .is_some_and(|total| total <= self.security.max_message_bytes);
        if !retain && !self.can_discard(chunk.size) {
            self.fail_message(reader, "552 5.3.4 Message size exceeds fixed maximum")
                .await?;
            return Ok(Intake::Handled(Flow::Close));
        }
        let read = if retain {
            read_chunk(
                reader,
                chunk.size,
                &mut self.tx.bdat_buffer,
                &mut self.tx.memory,
                self.tx.pace.get_or_insert_with(Pace::start),
            )
            .await?
        } else if discard_chunk(reader, chunk.size).await? {
            ChunkRead::Kept
        } else {
            ChunkRead::Timeout
        };
        if matches!(read, ChunkRead::Timeout) {
            return Ok(Intake::Handled(chunk_timeout(reader).await?));
        };
        if !retain {
            // Oversized chunks are drained so the stream stays in sync.
            return Ok(Intake::Handled(
                self.fail_message(reader, "552 5.3.4 Message size exceeds fixed maximum")
                    .await?,
            ));
        }
        if matches!(read, ChunkRead::NoMemory) {
            return Ok(Intake::Message(DataReadResult::NoMemory));
        }
        if !chunk.last {
            return Ok(Intake::Handled(
                reply(reader, b"250 2.0.0 BDAT chunk received\r\n").await?,
            ));
        }
        Ok(Intake::Message(DataReadResult::Complete(std::mem::take(
            &mut self.tx.bdat_buffer,
        ))))
    }

    /// Resolve one BURL chunk: a URLAUTH URL to a message in this server's
    /// store, fetched directly as the submission server acting for the
    /// authenticated user (`submit+<user>` or `authuser` URLs only). The
    /// content then goes through every check DATA and BDAT content does.
    async fn burl_chunk(&mut self, reader: &mut SmtpReader, args: &str) -> Result<Intake> {
        let Some(chunk) = protocol::parse_burl_args(args) else {
            return Ok(Intake::Handled(
                reply(reader, b"501 5.5.4 Syntax: BURL imap-url [LAST]\r\n").await?,
            ));
        };
        self.tx.bdat_started = true;
        self.tx.pace.get_or_insert_with(Pace::start);
        let remaining = self
            .security
            .max_message_bytes
            .saturating_sub(self.tx.bdat_buffer.len()) as u64;
        let mail_root = self.mail_root.clone();
        let db_path = self.db_path.clone();
        let user = self.authenticated_user.clone().unwrap_or_default();
        let url = chunk.url.to_string();
        let fetched = tokio::task::spawn_blocking(move || {
            urlauth::fetch(
                std::path::Path::new(&mail_root),
                db_path.as_deref().map(std::path::Path::new),
                &url,
                Requester::Submit(&user),
                remaining,
            )
        })
        .await
        .unwrap_or(Err(Refusal::Unavailable));
        let bytes = match fetched {
            Ok(bytes) => bytes,
            Err(refusal) => {
                // The URL is a bearer credential; only the outcome is logged.
                session_log!(self, "warn", "burl_refused", { "message_id": self.message_id, "reason": refusal.to_string() });
                let status = match refusal {
                    Refusal::Invalid | Refusal::Unresolved => {
                        "554 5.6.6 IMAP URL resolution failed"
                    }
                    Refusal::Untrusted => "554 5.7.8 URL resolution requires trust relationship",
                    Refusal::NotAuthorized => "554 5.7.0 IMAP URL authorization failed",
                    Refusal::TooLarge => "554 5.3.4 Message too big for system",
                    Refusal::Unavailable => "451 4.4.1 IMAP server unavailable",
                };
                // RFC 4468 section 4: a failed fetch fails the transaction.
                return Ok(Intake::Handled(self.fail_message(reader, status).await?));
            }
        };
        session_log!(self, "debug", "burl_resolved", { "message_id": self.message_id, "bytes": bytes.len(), "last": chunk.last });
        if !self.tx.memory.extend(&mut self.tx.bdat_buffer, &bytes) {
            return Ok(Intake::Message(DataReadResult::NoMemory));
        }
        if !chunk.last {
            return Ok(Intake::Handled(
                reply(
                    reader,
                    b"250 2.5.0 Waiting for additional BURL or BDAT commands\r\n",
                )
                .await?,
            ));
        }
        Ok(Intake::Message(DataReadResult::Complete(std::mem::take(
            &mut self.tx.bdat_buffer,
        ))))
    }

    /// Mail from other servers is taken as it comes: lines over 1000 bytes
    /// and undeclared 8-bit text are common mistakes that lose mail when
    /// refused, and harmless in a mailbox (`rmail_common::relay_form` puts
    /// them right in forwarded copies). Submitted mail is sent on in this
    /// server's name, so its client has to follow the rules.
    fn content_limits(&self) -> ContentLimits {
        ContentLimits {
            message_bytes: self.security.max_message_bytes,
            line_bytes: self.submitting().then_some(MAX_DATA_LINE_BYTES),
        }
    }

    /// Validate the declared body type against the content and prepend the
    /// Received header. Errors carry the rejection status.
    fn check_content(&self, mut data: Vec<u8>) -> std::result::Result<Bytes, &'static str> {
        let body = self.tx.body;
        if self.tx.bdat_started
            && body != MailBody::BinaryMime
            && !valid_text_message_form(&data, self.content_limits().line_bytes)
        {
            return Err("554 5.6.0 BDAT content requires canonical CRLF lines or BODY=BINARYMIME");
        }
        if data.contains(&0) && body != MailBody::BinaryMime {
            return Err("554 5.6.3 NUL requires BINARYMIME");
        }
        if self.submitting()
            && body == MailBody::SevenBit
            && data.iter().any(|byte| !byte.is_ascii())
        {
            return Err("554 5.6.3 8-bit content requires BODY=8BITMIME");
        }
        let head = &data[..trace_headers::header_len(&data)];
        if self.submitting() && !self.tx.smtp_utf8 && !head.is_ascii() {
            return Err("554 5.6.7 UTF-8 headers require SMTPUTF8");
        }
        if trace_headers::received_hops(&data) > trace_headers::MAX_RECEIVED_HOPS {
            return Err("554 5.4.6 Too many Received headers; mail loop");
        }
        // RFC 5322 section 3.6 allows one. With more, what a reader is shown
        // as the author need not be what was checked.
        if self.service != SmtpService::Lmtp && trace_headers::from_count(&data) > 1 {
            return Err("554 5.6.0 Message has more than one From header field");
        }
        data = trace_headers::strip_forged(data, crate::server_hostname());
        if self.submitting() {
            data = draft_protection::for_sending(data).map_err(|_| NOT_PROTECTED)?;
        }
        // RFC 6409 section 8. The message is signed when it is queued, so
        // what is added here is covered.
        if self.submitting() {
            let mut added =
                trace_headers::missing_origin_headers(&data, crate::server_hostname()).into_bytes();
            if !added.is_empty() {
                added.append(&mut data);
                data = added;
            }
        }
        let mut traced = received_header(
            self.peer,
            self.helo_name.as_deref(),
            self.service,
            self.extended_smtp,
            self.encrypted,
            self.authenticated_user.is_some(),
            self.tx.mt_priority,
        );
        traced.append(&mut data);
        Ok(Bytes::from(traced))
    }

    async fn scan(&self, data: Bytes) -> Scan {
        let envelope = ScanEnvelope {
            mail_from: self.tx.mail_from.clone(),
            rcpts: self.tx.rcpts.clone(),
            peer_ip: self.peer.map(|peer| peer.ip()),
            helo: self.helo_name.clone(),
            hostname: self.helo_name.clone(),
            user: self.authenticated_user.clone(),
        };
        match rmail_common::scanner::scan_message(&self.security, data.clone(), &envelope).await {
            Ok(verdict) => match verdict.action {
                ScanAction::Clean if verdict.headers.is_empty() => Scan::Deliver(data),
                ScanAction::Clean => Scan::Deliver(rmail_common::scanner::prepend_scan_headers(
                    data,
                    &verdict.headers,
                )),
                ScanAction::Quarantine => Scan::Quarantine(
                    rmail_common::scanner::prepend_scan_headers(data, &verdict.headers),
                    verdict
                        .reason
                        .unwrap_or_else(|| "The content checks suspect it".to_string()),
                ),
                ScanAction::Defer => {
                    session_log!(self, "info", "message_deferred_by_scanner", { "message_id": self.message_id, "reason": verdict.reason });
                    self.record("checks_refused", Default::default(), verdict.reason);
                    Scan::Reject("451 4.7.1 Greylisted, please try again later")
                }
                ScanAction::Reject => {
                    session_log!(self, "warn", "message_rejected_by_scanner", { "message_id": self.message_id, "reason": verdict.reason });
                    self.record("checks_refused", Default::default(), verdict.reason);
                    Scan::Reject("554 5.7.1 Message rejected: malware detected")
                }
            },
            Err(error) => {
                session_log!(self, "error", "scanner_failed", { "message_id": self.message_id, "error": error.to_string() });
                match self.security.scanner_failure_action {
                    ScannerFailureAction::Accept => Scan::Accept,
                    ScannerFailureAction::Reject => {
                        Scan::Reject("554 5.7.1 Message rejected: scanner unavailable")
                    }
                    ScannerFailureAction::Tempfail => {
                        Scan::Reject("451 4.7.1 Message scanner unavailable")
                    }
                }
            }
        }
    }

    /// Record the DMARC result for aggregate reports and, when enabled and
    /// asked for, queue failure reports (RFC 6591).
    async fn report_dmarc(&self, auth: &AuthenticationResults, data: &Bytes) {
        let (Some(db_path), Some(domain)) = (self.db_path.clone(), auth.dmarc_domain.clone())
        else {
            return;
        };
        let event = (
            db_path,
            domain,
            auth.header_from.clone(),
            self.tx.mail_from.clone(),
            self.peer.map(|peer| peer.ip().to_string()),
            auth.dkim.clone(),
            auth.spf.clone(),
            auth.dmarc.clone(),
        );
        let recorded = tokio::task::spawn_blocking(move || {
            let (db, domain, from, envelope, ip, dkim, spf, dmarc) = event;
            rmail_common::db::add_dmarc_event(
                db,
                &domain,
                from.as_deref(),
                envelope.as_deref(),
                ip.as_deref(),
                dkim.as_deref(),
                spf.as_deref(),
                dmarc.as_deref(),
                None,
            )
        })
        .await;
        if !matches!(recorded, Ok(Ok(_))) {
            session_log!(self, "warn", "dmarc_event_record_failed", { "message_id": self.message_id });
        }

        let Some(request) = auth.failure_report.as_ref() else {
            return;
        };
        if !self.security.dmarc_failure_reports
            || auth.dmarc.as_deref() == Some("pass")
            || !crate::limits::failure_report_allowed(&request.domain)
        {
            return;
        }
        let candidates = request
            .recipients
            .iter()
            .map(|(address, _)| address.clone())
            .collect();
        let authorized =
            rmail_common::mail_auth::authorized_report_destinations(&request.domain, candidates)
                .await;
        let mail_root = std::path::PathBuf::from(&self.mail_root);
        for recipient in authorized {
            let message = rmail_common::mail_auth::failure_report_message(
                &rmail_common::mail_auth::FailureReport {
                    request,
                    reporting_mta: crate::server_hostname(),
                    recipient: &recipient,
                    source_ip: self.peer.map(|peer| peer.ip()),
                    original_mail_from: self
                        .tx
                        .mail_from
                        .as_deref()
                        .filter(|from| !from.is_empty()),
                    arrival: chrono::Utc::now(),
                    dkim: auth.dkim.as_deref(),
                    spf: auth.spf.as_deref(),
                    message: data,
                },
            );
            // ruf may carry a size limit (e.g. mailto:a@b!10k).
            let max_size = request
                .recipients
                .iter()
                .find(|(address, _)| *address == recipient)
                .map_or(0, |(_, size)| *size);
            if max_size > 0 && message.len() > max_size {
                continue;
            }
            let mail_root = mail_root.clone();
            let queued = tokio::task::spawn_blocking(move || {
                rmail_common::outbound::queue_generated(
                    &mail_root,
                    &recipient,
                    &message,
                    Default::default(),
                )
            })
            .await;
            if !matches!(queued, Ok(Ok(_))) {
                session_log!(self, "warn", "dmarc_failure_report_queue_failed", { "message_id": self.message_id, "domain": request.domain });
            }
        }
    }

    /// What to do with the message under the policy of its From domain.
    fn dmarc_action(&self, auth: &AuthenticationResults) -> DmarcAction {
        if !self.is_inbound() {
            return DmarcAction::Deliver;
        }
        match auth.dmarc.as_deref() {
            _ if auth.dmarc_undecided && self.enforce_dmarc => DmarcAction::Defer,
            _ if auth.dmarc_undecided => DmarcAction::Junk,
            Some("reject") if self.enforce_dmarc => DmarcAction::Reject,
            Some("reject" | "quarantine") => DmarcAction::Junk,
            _ => DmarcAction::Deliver,
        }
    }

    /// SPF, DKIM, DMARC and ARC evaluation, recorded in metrics.
    async fn authenticate_sender(&self, data: &Bytes) -> AuthenticationResults {
        #[cfg(test)]
        if let Some(results) = test_results::of(&self.mail_root, self.tx.mail_from.as_deref()) {
            return results;
        }
        let auth = match rmail_common::mail_auth::analyze_message(
            data,
            self.peer.map(|peer| peer.ip()),
            self.helo_name.as_deref(),
            "localhost",
            self.tx.mail_from.as_deref(),
        )
        .await
        {
            Ok(results) => results,
            Err(error) => {
                session_log!(self, "warn", "mail_auth_failed", { "message_id": self.message_id, "error": error.to_string() });
                AuthenticationResults::default()
            }
        };
        for limit in &auth.signature_limits {
            session_log!(self, "info", "signature_limit_reached", { "message_id": self.message_id, "reason": limit });
        }
        match auth.arc.as_deref() {
            Some("pass") => metrics::inc_arc_pass(),
            Some("none") => {}
            _ => metrics::inc_arc_fail(),
        }
        match auth.dkim.as_deref() {
            Some(result) if result.starts_with("pass") => metrics::inc_dkim_pass(),
            Some(_) => metrics::inc_dkim_fail(),
            None => {}
        }
        match auth.spf.as_deref() {
            Some("pass") => metrics::inc_spf_pass(),
            Some(_) => metrics::inc_spf_fail(),
            None => {}
        }
        match auth.dmarc.as_deref() {
            Some("pass") => metrics::inc_dmarc_pass(),
            Some("quarantine") => metrics::inc_dmarc_quarantine(),
            Some("reject") => metrics::inc_dmarc_reject(),
            _ => {}
        }
        auth
    }

    /// Final reply. LMTP answers once per accepted RCPT, aggregating alias
    /// targets back to the address the client used.
    async fn hold_message(
        &mut self,
        reader: &mut SmtpReader,
        data: Bytes,
        release_at: i64,
    ) -> Result<Flow> {
        let user = self.authenticated_user.clone().unwrap_or_default();
        let held = rmail_common::hold::Held {
            mail_from: self.tx.mail_from.clone().unwrap_or_else(|| user.clone()),
            user,
            recipients: self.tx.given_rcpts.clone(),
            release_at,
            tracking_id: self.message_id.clone().unwrap_or_default(),
            ..Default::default()
        };
        let mail_root = std::path::PathBuf::from(&self.mail_root);
        let stored =
            tokio::task::spawn_blocking(move || rmail_common::hold::hold(&mail_root, held, &data))
                .await;
        match stored {
            Ok(Ok(held)) => {
                session_log!(self, "info", "message_held", { "message_id": self.message_id, "hold_id": held.id, "release_at": release_at, "recipient_count": held.recipients.len() });
                let facts = Facts {
                    outcome: Some(Outcome::Held),
                    due_at: Some(release_at),
                    ..Default::default()
                };
                self.record("held", facts, None);
                let status = format!(
                    "250 2.0.0 Message held until {}",
                    chrono::DateTime::from_timestamp(release_at, 0)
                        .unwrap_or_default()
                        .format("%Y-%m-%dT%H:%M:%SZ")
                );
                self.complete_message(reader, &status).await?;
            }
            _ => {
                session_log!(self, "error", "message_hold_failed", { "message_id": self.message_id });
                let status = "451 4.3.0 Could not hold the message";
                self.record_refusal(status);
                self.complete_message(reader, status).await?;
            }
        }
        self.abort_transaction();
        Ok(Flow::Continue)
    }

    async fn finish_message(&self, reader: &mut SmtpReader, report: &DeliveryReport) -> Result<()> {
        self.record_report(report);
        let partial = self.tx.rcpts.iter().any(|target| !report.reached(target));
        let writer = reader.get_mut();
        if self.service == SmtpService::Lmtp {
            if report.any_accepted() {
                metrics::inc_lmtp_message_received(self.peer);
            }
            for group in &self.tx.groups {
                let status = report.group_status(group);
                if status == REFUSED {
                    let refused = self.refusal_reply(report, &group.targets);
                    writer.write_all(refused.as_bytes()).await?;
                    continue;
                }
                writer
                    .write_all(format!("{status} <{}>\r\n", group.given).as_bytes())
                    .await?;
            }
        } else if report.accepted() {
            metrics::inc_smtp_message_received(
                self.peer,
                self.implicit_tls,
                self.encrypted,
                self.extended_smtp,
            );
            if let Some(user) = self.authenticated_user.as_deref() {
                record_submission_message(
                    user,
                    self.security.submission_max_messages_per_user_per_day,
                    self.security.submission_max_messages_per_domain_per_hour,
                );
            }
            session_log!(self, "info", "data_completed", { "message_id": self.message_id, "result": if partial { "partially_accepted" } else { "accepted" } });
            writer.write_all(b"250 2.0.0 Message accepted\r\n").await?;
        } else {
            let status = report.refusal();
            session_log!(self, "warn", "data_completed", { "message_id": self.message_id, "result": "refused", "status": status });
            let line = if status == REFUSED {
                self.refusal_reply(report, &self.tx.rcpts)
            } else {
                format!("{status}\r\n")
            };
            writer.write_all(line.as_bytes()).await?;
        }
        writer.flush().await?;
        Ok(())
    }
}

enum Intake {
    Message(DataReadResult),
    /// A reply was already sent (chunk accepted, or an error).
    Handled(Flow),
}

/// Why the sender's DMARC policy puts the message in Junk.
fn dmarc_reason(auth: &AuthenticationResults) -> String {
    let domain = auth
        .dmarc_domain
        .as_deref()
        .unwrap_or("the sender's domain");
    match auth.dmarc.as_deref() {
        Some(policy) if !auth.dmarc_undecided => format!(
            "Neither SPF nor DKIM shows that it comes from {domain}, whose DMARC policy asks for \"{policy}\""
        ),
        _ => format!("The DMARC policy of {domain} could not be checked, as DNS did not answer"),
    }
}

enum DmarcAction {
    Deliver,
    /// The policy asks for quarantine, or for a refusal this server is not
    /// set to give.
    Junk,
    /// A DNS failure hid a result that could have passed; try again later.
    Defer,
    Reject,
}

enum Scan {
    /// Clean; deliver (possibly with scanner headers added).
    Deliver(Bytes),
    /// Deliver to the Junk folder, and why.
    Quarantine(Bytes, String),
    /// Scanner failed and policy says accept anyway.
    Accept,
    Reject(&'static str),
}

/// Authentication results for the session tests, which cannot publish DNS
/// records: set per envelope sender in a test's own mail root.
#[cfg(test)]
pub(crate) mod test_results {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{LazyLock, Mutex};

    use rmail_common::mail_auth::AuthenticationResults;

    type Key = (PathBuf, String);
    static RESULTS: LazyLock<Mutex<HashMap<Key, AuthenticationResults>>> =
        LazyLock::new(Mutex::default);

    pub(crate) fn set(mail_root: &Path, mail_from: &str, results: AuthenticationResults) {
        let key = (mail_root.to_path_buf(), mail_from.to_string());
        RESULTS.lock().unwrap().insert(key, results);
    }

    pub(super) fn of(mail_root: &str, mail_from: Option<&str>) -> Option<AuthenticationResults> {
        let key = (
            PathBuf::from(mail_root),
            mail_from.unwrap_or_default().to_string(),
        );
        RESULTS.lock().unwrap().get(&key).cloned()
    }
}
