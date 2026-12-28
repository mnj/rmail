//! One SMTP/LMTP conversation.
//!
//! [`process_stream`] reads command lines and hands each one to
//! [`Session::handle_command`]. Command handlers live here (greeting, AUTH,
//! MAIL, RSET, STARTTLS), in [`recipients`] (RCPT) and in [`message`]
//! (DATA/BDAT through delivery). Handlers return a [`Flow`] telling the read
//! loop whether to continue, close, or upgrade to TLS.

mod calendar;
mod delivery;
mod etrn;
mod feedback;
mod filter;
mod history;
mod message;
mod passing_on;
mod recipients;
mod refusal;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rmail_common::access::Access;
use rmail_common::auth::{ChannelBindings, ScramChannelBindingPolicy};
use rmail_common::config::SecurityConfig;
use rmail_common::metrics;
use rmail_common::oauth::OAuthValidator;
use rmail_common::outbound::{DELIVERBY_MIN_SECONDS, DeliverBy, DeliverByMode, DsnOptions};
use rmail_common::tracking::new_tracking_id;
use tokio::io::{AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{OwnedSemaphorePermit, watch};
use tokio::time::{timeout, timeout_at};

use crate::data::Pace;
use crate::limits::{
    SenderLimit, auth_block_remaining, sender_limit_reached, submission_quota_available,
};
use crate::memory::{Client, Reservation};
use crate::protocol::{self, Command as SmtpCommand, parse_command, parse_mail_from_args};
use crate::trace::{ConnectionTrace, ReplyTrackingStream, emit_tracking};
use crate::{
    AsyncStream, COMMAND_IDLE_TIMEOUT, STARTTLS_HANDSHAKE_TIMEOUT, SmtpService, authenticate,
    server_hostname, tls,
};

#[cfg(test)]
pub(crate) use delivery::ACCOUNT_STORES;
#[cfg(test)]
pub(crate) use delivery::is_forwarded_recipient;
#[cfg(test)]
pub(crate) use filter::ACCOUNT_RUNS;
#[cfg(test)]
pub(crate) use message::test_results;
#[cfg(test)]
pub(crate) use passing_on::test_dns;

/// How long a connection beyond the rate may take to send webmail's sign-in,
/// which comes at once.
const WEBMAIL_SIGN_IN_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) type SmtpReader = BufReader<ReplyTrackingStream>;

/// Log an event tagged with this session's connection ID and peer.
macro_rules! session_log {
    ($session:expr, $level:expr, $event:expr, { $($key:literal : $value:expr),* $(,)? }) => {
        smtp_log!($level, $event, {
            "connection_id": $session.trace.id,
            "peer": $session.peer.map(|address| address.to_string())
            $(, $key: $value)*
        })
    };
}
pub(super) use session_log;

/// What the read loop does after a command.
pub(super) enum Flow {
    Continue,
    Close,
    /// The 220 reply was sent; hand the stream to TLS.
    StartTls(Arc<tls::TlsContext>),
}

/// One accepted RCPT.
pub(super) struct RecipientGroup {
    /// The address as the client gave it.
    pub given: String,
    /// The mailboxes or forwarding addresses it stands for.
    pub targets: Vec<String>,
    pub dsn: DsnOptions,
}

/// Envelope state of the current MAIL transaction.
struct Transaction {
    mail_from: Option<String>,
    /// MAIL FROM was accepted and RCPT/DATA may follow.
    active: bool,
    body: protocol::MailBody,
    smtp_utf8: bool,
    require_tls: bool,
    /// RFC 4954 AUTH= submitter, kept only when the session's authenticated
    /// identity vouches for it; otherwise it is treated as `AUTH=<>`.
    auth_submitter: Option<String>,
    dsn: DsnOptions,
    rcpts: Vec<String>,
    /// The RCPT addresses as given, before alias expansion; a held message
    /// is submitted to these when it is released.
    given_rcpts: Vec<String>,
    /// Every accepted RCPT with its targets. LMTP sends one final reply for
    /// each, and failure reports name the address the sender used.
    groups: Vec<RecipientGroup>,
    /// The size the client declared (RFC 1870), or 0.
    declared_size: usize,
    /// RFC 4865: when a held message is to be released (Unix time).
    release_at: Option<i64>,
    /// RFC 6710 priority assigned under the MIXER policy.
    mt_priority: Option<i8>,
    /// RFC 2852 deadline, carried into the outbound queue.
    deliver_by: Option<DeliverBy>,
    bdat_buffer: Vec<u8>,
    bdat_started: bool,
    /// The time left for the BDAT chunks, the waits between them included.
    pace: Option<Pace>,
    /// What the message being received holds of the shared memory budget,
    /// until it is delivered.
    memory: Reservation,
    /// Why this server's own checks put the message in Junk.
    junk_reason: Option<String>,
    /// Why the message may not go to other servers, once that was looked at.
    held_back: tokio::sync::OnceCell<Option<&'static str>>,
    /// Who takes the mail of the domains it would go to.
    served: tokio::sync::Mutex<passing_on::ServedDomains>,
}

impl Default for Transaction {
    fn default() -> Self {
        Self {
            mail_from: None,
            active: false,
            body: protocol::MailBody::SevenBit,
            smtp_utf8: false,
            require_tls: false,
            auth_submitter: None,
            dsn: DsnOptions::default(),
            rcpts: Vec::new(),
            given_rcpts: Vec::new(),
            groups: Vec::new(),
            declared_size: 0,
            release_at: None,
            mt_priority: None,
            deliver_by: None,
            bdat_buffer: Vec::new(),
            bdat_started: false,
            pace: None,
            memory: Reservation::new(Client::Site),
            junk_reason: None,
            held_back: tokio::sync::OnceCell::new(),
            served: Default::default(),
        }
    }
}

pub(super) struct Session {
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    /// Channel-binding data of this TLS session (empty when plaintext).
    channel_bindings: ChannelBindings,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    /// The stream is TLS-protected (SMTPS or after STARTTLS).
    encrypted: bool,
    implicit_tls: bool,
    enforce_dmarc: bool,
    security: Arc<SecurityConfig>,
    service: SmtpService,
    trace: ConnectionTrace,
    oauth: Option<OAuthValidator>,
    max_recipients: usize,
    command_limit: usize,
    recent_commands: VecDeque<Instant>,
    helo_name: Option<String>,
    extended_smtp: bool,
    authenticated_user: Option<String>,
    /// What the user signed in with; the session ends with it.
    access: Option<Access>,
    /// Beyond the connection rate, for webmail's own sign-in only; see
    /// [`crate::limits::webmail_only_connection`].
    webmail_only: Option<OwnedSemaphorePermit>,
    /// The addresses the authenticated user may send as: their own and the
    /// aliases that deliver to them (`db::sender_addresses`).
    sender_addresses: Vec<String>,
    /// The aliases among them could not be read, so an address that is
    /// missing may be the user's own.
    aliases_unread: bool,
    /// Webmail on this host authenticated with the local submission secret
    /// (`X-RMAIL-WEBMAIL`); loopback traffic stands in for TLS.
    local_trusted: bool,
    /// Tracking ID of the current transaction (set by MAIL).
    message_id: Option<String>,
    tx: Transaction,
    /// Incremented by every MAIL; recipient bookkeeping below is keyed by it
    /// so state from earlier transactions is never reused.
    generation: u64,
    recipient_dsn: HashMap<String, (u64, DsnOptions)>,
    /// Alias/catchall targets, which receive ARC seals when relayed.
    forwarded_recipient: HashMap<String, u64>,
    /// True once the server is to stop.
    shutdown: Option<watch::Receiver<bool>>,
}

// session_encrypted indicates whether the stream is protected by TLS (SMTPS,
// or after a successful STARTTLS upgrade). Password mechanisms are only
// offered on encrypted sessions.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_stream(
    stream: Box<dyn AsyncStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    session_encrypted: bool,
    enforce_dmarc: bool,
    send_greeting: bool,
    security: Arc<SecurityConfig>,
    service: SmtpService,
    trace: Option<ConnectionTrace>,
) -> Result<()> {
    process_stream_with_bindings(
        stream,
        mail_root,
        tls_ctx,
        db_path,
        peer,
        session_encrypted,
        enforce_dmarc,
        send_greeting,
        security,
        service,
        trace,
        None,
        None,
        None,
    )
    .await
}

// `channel_bindings` carries the TLS channel-binding data captured at the
// handshake. Without it an encrypted session only offers
// tls-server-end-point from the TLS context.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_stream_with_bindings(
    stream: Box<dyn AsyncStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    session_encrypted: bool,
    enforce_dmarc: bool,
    send_greeting: bool,
    security: Arc<SecurityConfig>,
    service: SmtpService,
    trace: Option<ConnectionTrace>,
    channel_bindings: Option<ChannelBindings>,
    webmail_only: Option<OwnedSemaphorePermit>,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<()> {
    let channel_bindings = match channel_bindings {
        Some(bindings) => bindings,
        None if session_encrypted => ChannelBindings {
            tls_server_end_point: tls_ctx
                .as_ref()
                .map(|context| context.server_end_point.clone())
                .filter(|binding| !binding.is_empty()),
            tls_exporter: None,
        },
        None => ChannelBindings::default(),
    };
    let oauth = security
        .oauth
        .clone()
        .map(OAuthValidator::new)
        .transpose()
        .context("initializing OAuth token introspection")?;
    let trace = trace.unwrap_or_else(|| ConnectionTrace::new(None));
    let mut reader = BufReader::new(ReplyTrackingStream::new(stream, trace.clone(), peer));
    let command_limit = security.smtp_max_commands_per_minute.max(1);
    let mut session = Session {
        mail_root,
        tls_ctx,
        channel_bindings,
        db_path,
        peer,
        encrypted: session_encrypted,
        implicit_tls: session_encrypted,
        enforce_dmarc,
        max_recipients: match service {
            SmtpService::Mta | SmtpService::Lmtp => security.smtp_max_recipients.max(1),
            SmtpService::Submission => security.submission_max_recipients.max(1),
        },
        security,
        service,
        trace,
        oauth,
        command_limit,
        recent_commands: VecDeque::with_capacity(command_limit.min(1_024)),
        helo_name: None,
        extended_smtp: false,
        authenticated_user: None,
        access: None,
        webmail_only,
        sender_addresses: Vec::new(),
        aliases_unread: false,
        local_trusted: false,
        message_id: None,
        tx: Transaction::default(),
        generation: 0,
        recipient_dsn: HashMap::new(),
        forwarded_recipient: HashMap::new(),
        shutdown,
    };
    session_log!(session, "info", "session_started", { "service": service.as_str(), "encrypted": session_encrypted, "tls_configured": session.tls_ctx.is_some(), "dmarc_enforced": enforce_dmarc });
    if send_greeting {
        // RFC 5321 section 4.2: the greeting starts with the server's domain.
        let host = server_hostname();
        let greeting = if service == SmtpService::Lmtp {
            format!("220 {host} LMTP rMail ready\r\n")
        } else {
            format!("220 {host} ESMTP rMail ready\r\n")
        };
        send(&mut reader, greeting.as_bytes()).await?;
    }

    let mut said_goodbye = false;
    let sign_in_by = tokio::time::Instant::now() + WEBMAIL_SIGN_IN_TIMEOUT;
    loop {
        let mut deadline = tokio::time::Instant::now() + COMMAND_IDLE_TIMEOUT;
        if session.webmail_only.is_some() {
            deadline = deadline.min(sign_in_by);
        }
        if let Some(pace) = session.tx.pace {
            deadline = deadline.min(pace.deadline());
        }
        let line = match timeout_at(
            deadline,
            protocol::read_bounded_line(&mut reader, protocol::MAX_AUTH_LINE_BYTES),
        )
        .await
        {
            Err(_) => {
                let writer = reader.get_mut();
                let _ = writer.write_all(b"421 4.4.2 Timeout\r\n").await;
                let _ = writer.flush().await;
                break;
            }
            Ok(Err(error)) => return Err(error.into()),
            Ok(Ok(protocol::BoundedLine::Eof)) => break,
            Ok(Ok(protocol::BoundedLine::TooLong(start))) => {
                let refused =
                    session.refuse_line(&mut reader, &start, b"500 5.5.2 Line too long\r\n");
                match refused.await? {
                    Flow::Continue => continue,
                    _ => break,
                }
            }
            Ok(Ok(protocol::BoundedLine::Line(line))) => line,
        };
        if session.signed_out(&mut reader).await? {
            break;
        }
        match session.handle_command(&mut reader, &line).await? {
            Flow::Continue => {}
            Flow::Close => {
                said_goodbye = line.trim_ascii().eq_ignore_ascii_case(b"QUIT");
                break;
            }
            Flow::StartTls(acceptor) => {
                // Stop tracking plaintext bytes; the TLS session reports its own.
                reader.get_mut().disable();
                let inner = reader.into_inner();
                let started = Instant::now();
                let handshake =
                    timeout(STARTTLS_HANDSHAKE_TIMEOUT, acceptor.acceptor.accept(inner)).await;
                metrics::observe_tls_handshake_duration(started.elapsed());
                return match handshake {
                    Ok(Ok(tls_stream)) => {
                        session_log!(session, "info", "starttls_completed", {});
                        let channel_bindings = acceptor.channel_bindings(tls_stream.get_ref().1);
                        // RFC 3207: all state is discarded; the client must EHLO again.
                        Box::pin(process_stream_with_bindings(
                            Box::new(tls_stream),
                            session.mail_root,
                            Some(acceptor),
                            session.db_path,
                            peer,
                            true,
                            enforce_dmarc,
                            false,
                            session.security,
                            service,
                            Some(session.trace),
                            Some(channel_bindings),
                            None,
                            session.shutdown,
                        ))
                        .await
                    }
                    Ok(Err(error)) => {
                        session_log!(session, "warn", "starttls_failed", { "error": error.to_string() });
                        Err(anyhow::anyhow!("TLS accept error: {error}"))
                    }
                    Err(_) => {
                        session_log!(session, "warn", "starttls_failed", { "error": "handshake timed out" });
                        Err(anyhow::anyhow!("TLS accept timeout"))
                    }
                };
            }
        }
    }
    if !said_goodbye {
        rmail_common::net::close(&mut reader).await;
    }
    session_log!(session, "info", "session_closed", { "encrypted": session.encrypted });
    emit_tracking(session.trace.event(
        peer,
        session.message_id.clone(),
        "connection",
        "disconnected",
    ));
    Ok(())
}

/// Write a reply and flush.
pub(super) async fn send(reader: &mut SmtpReader, reply: &[u8]) -> Result<()> {
    let writer = reader.get_mut();
    writer.write_all(reply).await?;
    writer.flush().await?;
    Ok(())
}

/// Write a reply and continue with the next command.
pub(super) async fn reply(reader: &mut SmtpReader, reply: &[u8]) -> Result<Flow> {
    send(reader, reply).await?;
    Ok(Flow::Continue)
}

#[cfg(test)]
pub(crate) fn parse_mail_from_arg(cmd: &str) -> Option<Option<String>> {
    parse_mail_from_args(cmd.strip_prefix("MAIL")?.trim_start())
        .ok()
        .map(|parsed| parsed.sender)
}

impl Session {
    async fn handle_command(&mut self, reader: &mut SmtpReader, line: &[u8]) -> Result<Flow> {
        if !line.ends_with(b"\r\n") {
            let refusal = b"500 5.5.2 Command line must end with CRLF\r\n";
            return self.refuse_line(reader, line, refusal).await;
        }
        let Ok(cmd) = std::str::from_utf8(line) else {
            let refusal = b"500 5.5.2 Command is not valid UTF-8\r\n";
            return self.refuse_line(reader, line, refusal).await;
        };
        let cmd = cmd.trim_end_matches(['\r', '\n']);
        if cmd.is_empty() {
            return Ok(Flow::Continue);
        }
        let command = parse_command(cmd);
        if !self.within_command_rate() {
            send(reader, b"421 4.7.0 Command rate limit exceeded\r\n").await?;
            return Ok(Flow::Close);
        }
        if line.len() > protocol::command_line_limit(&command) {
            return self
                .refuse_line(reader, line, b"500 5.5.2 Line too long\r\n")
                .await;
        }
        self.record_command(&command, cmd);
        if self.webmail_only.is_some()
            && !matches!(&command, SmtpCommand::Ehlo(_) | SmtpCommand::Quit)
            && !self.local_webmail_auth(&command)
        {
            send(reader, b"421 4.7.0 Connection rate limit exceeded\r\n").await?;
            return Ok(Flow::Close);
        }
        let step = self.envelope_step(&command);
        let flow = self.run_command(reader, command, line).await?;
        if let Some(step) = step {
            self.record_envelope(step);
        }
        Ok(flow)
    }

    async fn run_command(
        &mut self,
        reader: &mut SmtpReader,
        command: SmtpCommand<'_>,
        line: &[u8],
    ) -> Result<Flow> {
        if let Some(rejection) = self.policy_rejection(&command) {
            if let SmtpCommand::Bdat(_) = command {
                return self.refuse_line(reader, line, rejection).await;
            }
            return reply(reader, rejection).await;
        }

        match command {
            SmtpCommand::Helo(name) => self.greet(reader, name, "HELO").await,
            SmtpCommand::Ehlo(name) => self.greet(reader, name, "EHLO").await,
            SmtpCommand::Lhlo(name) => self.greet(reader, name, "LHLO").await,
            SmtpCommand::Auth(args) => self.auth(reader, args).await,
            SmtpCommand::Mail(args) => self.mail(reader, args).await,
            SmtpCommand::Rcpt(args) => self.rcpt(reader, args).await,
            SmtpCommand::Data => self.message(reader, message::Chunk::Data).await,
            SmtpCommand::Bdat(args) => self.message(reader, message::Chunk::Bdat(args)).await,
            SmtpCommand::Burl(args) => self.message(reader, message::Chunk::Burl(args)).await,
            SmtpCommand::Rset => {
                self.reset_transaction();
                reply(reader, b"250 2.0.0 Reset state\r\n").await
            }
            SmtpCommand::Noop => reply(reader, b"250 2.0.0 OK\r\n").await,
            SmtpCommand::Etrn(args) => self.etrn(reader, args).await,
            SmtpCommand::Vrfy | SmtpCommand::Expn => {
                reply(
                    reader,
                    b"252 2.5.2 Cannot VRFY user, but will accept message if valid\r\n",
                )
                .await
            }
            SmtpCommand::Help => {
                reply(
                    reader,
                    b"214 2.0.0 Commands: HELO EHLO MAIL RCPT DATA BDAT BURL RSET NOOP QUIT STARTTLS AUTH VRFY HELP\r\n",
                )
                .await
            }
            SmtpCommand::Quit => {
                send(reader, b"221 2.0.0 Bye\r\n").await?;
                Ok(Flow::Close)
            }
            SmtpCommand::StartTls => self.starttls(reader).await,
            SmtpCommand::BadSyntax => {
                let refusal = b"501 5.5.2 Syntax error in parameters or arguments\r\n";
                self.refuse_line(reader, line, refusal).await
            }
            SmtpCommand::Unknown => {
                session_log!(self, "warn", "unknown_command", { "encrypted": self.encrypted });
                reply(reader, b"500 5.5.2 Command unrecognized\r\n").await
            }
        }
    }

    /// Sliding one-minute command budget per session.
    fn within_command_rate(&mut self) -> bool {
        let now = Instant::now();
        while self
            .recent_commands
            .front()
            .is_some_and(|seen| now.duration_since(*seen) >= Duration::from_secs(60))
        {
            self.recent_commands.pop_front();
        }
        if self.recent_commands.len() >= self.command_limit {
            return false;
        }
        self.recent_commands.push_back(now);
        true
    }

    /// Emit tracking and log events for a command.
    fn record_command(&mut self, command: &SmtpCommand<'_>, raw: &str) {
        let logged = protocol::logged_command(command, raw);
        // A MAIL inside a transaction is refused and starts nothing.
        if matches!(command, SmtpCommand::Mail(_)) && !self.tx.active {
            self.message_id = Some(new_tracking_id("message"));
            self.trace.set_message_id(self.message_id.clone());
        }
        let verb = logged
            .split_ascii_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let mut event = self
            .trace
            .event(self.peer, self.message_id.clone(), "command", &verb);
        event.detail = Some(logged.clone());
        emit_tracking(event);
        session_log!(self, "info", "command_received", { "message_id": self.message_id, "encrypted": self.encrypted, "command": logged, "authenticated_user": self.authenticated_user, "mail_from": self.tx.mail_from, "recipient_count": self.tx.rcpts.len() });
    }

    /// Service rules (LMTP, submission) and RFC sequencing checks that apply
    /// before a command runs.
    fn policy_rejection(&self, command: &SmtpCommand<'_>) -> Option<&'static [u8]> {
        if self.service == SmtpService::Lmtp {
            if matches!(command, SmtpCommand::Helo(_) | SmtpCommand::Ehlo(_)) {
                return Some(b"500 5.5.1 LMTP requires LHLO\r\n");
            }
            if matches!(command, SmtpCommand::Auth(_) | SmtpCommand::StartTls) {
                return Some(b"502 5.5.1 Command not supported by LMTP\r\n");
            }
            if self.helo_name.is_none()
                && matches!(
                    command,
                    SmtpCommand::Mail(_)
                        | SmtpCommand::Rcpt(_)
                        | SmtpCommand::Data
                        | SmtpCommand::Bdat(_)
                )
            {
                return Some(b"503 5.5.1 Send LHLO first\r\n");
            }
        } else if matches!(command, SmtpCommand::Lhlo(_)) {
            return Some(b"500 5.5.1 LHLO is only valid for LMTP\r\n");
        }

        let local_webmail_auth = self.local_webmail_auth(command);
        let protected = self.encrypted || self.local_trusted || local_webmail_auth;
        if self.service == SmtpService::Submission {
            if !protected
                && !matches!(
                    command,
                    SmtpCommand::Ehlo(_)
                        | SmtpCommand::Helo(_)
                        | SmtpCommand::StartTls
                        | SmtpCommand::Noop
                        | SmtpCommand::Rset
                        | SmtpCommand::Help
                        | SmtpCommand::Quit
                )
            {
                return Some(b"530 5.7.0 Must issue STARTTLS first\r\n");
            }
            if protected
                && self.authenticated_user.is_none()
                && matches!(command, SmtpCommand::Mail(_))
            {
                return Some(b"530 5.7.0 Authentication required\r\n");
            }
        }

        protocol::preflight(
            command,
            protocol::SessionContext {
                greeted: self.helo_name.is_some(),
                extended_smtp: self.extended_smtp,
                encrypted: protected,
                authenticated: self.authenticated_user.is_some(),
                transaction_active: self.tx.active,
                recipients: self.tx.rcpts.len(),
            },
        )
    }

    /// Discard the transaction (RSET, new greeting, completed message).
    fn reset_transaction(&mut self) {
        self.tx = Transaction::default();
        self.message_id = None;
        self.trace.set_message_id(None);
    }

    /// Abandon the transaction after a rejected message; the client must
    /// start over with MAIL. Until then, what is said still belongs to the
    /// history of that message.
    fn abort_transaction(&mut self) {
        // All of it: whatever stays would be said of the next message.
        self.tx = Transaction::default();
    }

    /// Whose share of the memory for large messages this session uses.
    fn memory_client(&self) -> Client {
        match &self.authenticated_user {
            Some(user) => Client::User(user.to_ascii_lowercase()),
            None if self.service == SmtpService::Lmtp => Client::Site,
            None => Client::peer(self.peer.map(|peer| peer.ip())),
        }
    }

    /// This TLS session has channel-binding data for SCRAM-SHA-256-PLUS.
    fn channel_binding_available(&self) -> bool {
        self.encrypted && self.channel_bindings.is_available()
    }

    /// SCRAM-SHA-256-PLUS is configured and listed in the EHLO reply.
    fn scram_plus_advertised(&self) -> bool {
        self.channel_binding_available()
            && self
                .security
                .smtp_sasl_mechanisms
                .iter()
                .any(|mechanism| mechanism.eq_ignore_ascii_case("SCRAM-SHA-256-PLUS"))
    }

    /// `AUTH X-RMAIL-WEBMAIL` from this host's loopback on the submission
    /// service: webmail sending as its signed-in user.
    fn local_webmail_auth(&self, command: &SmtpCommand<'_>) -> bool {
        self.service == SmtpService::Submission
            && self.peer.is_some_and(|peer| peer.ip().is_loopback())
            && matches!(command, SmtpCommand::Auth(args) if args
                .split_ascii_whitespace()
                .next()
                .is_some_and(|mechanism| mechanism.eq_ignore_ascii_case(authenticate::WEBMAIL_MECHANISM)))
    }

    /// The session is held to the submission rules (own sender address,
    /// From alignment, sending caps): the submission service, and any session
    /// that authenticated. AUTH is also offered on port 25 after STARTTLS, and
    /// signing in there must not be a way around them.
    fn submitting(&self) -> bool {
        self.service == SmtpService::Submission || self.authenticated_user.is_some()
    }

    /// The mail comes from outside: port 25, not signed in. Only then do the
    /// policies about strangers apply (DMARC, blocklists, greylisting). A
    /// signed-in user's message comes from their own computer, and LMTP mail
    /// from this site's relay, so the peer's address says nothing about either.
    fn is_inbound(&self) -> bool {
        self.service == SmtpService::Mta && self.authenticated_user.is_none()
    }

    /// The AUTH extension is offered on this session (EHLO lists it until
    /// the client authenticates).
    fn auth_supported(&self) -> bool {
        self.service != SmtpService::Lmtp && self.encrypted && self.db_path.is_some()
    }

    /// BURL (RFC 4468) is offered to authenticated submission clients.
    fn burl_available(&self) -> bool {
        self.service == SmtpService::Submission
            && self.db_path.is_some()
            && self.authenticated_user.is_some()
    }

    async fn greet(&mut self, reader: &mut SmtpReader, name: &str, verb: &str) -> Result<Flow> {
        if !protocol::valid_helo_domain(name) {
            return reply(reader, b"501 5.5.2 Invalid HELO/EHLO domain\r\n").await;
        }
        let extended = verb != "HELO";
        session_log!(self, "info", "greeting_received", { "verb": verb });
        self.helo_name = Some(name.to_string());
        self.extended_smtp = extended;
        let response = if extended {
            let mut response = format!("250-{} Hello {name}\r\n", server_hostname());
            if self.service != SmtpService::Lmtp && !self.encrypted && self.tls_ctx.is_some() {
                response.push_str("250-STARTTLS\r\n");
            }
            if self.auth_supported() && self.authenticated_user.is_none() {
                response.push_str(&format!(
                    "250-AUTH {}\r\n",
                    protocol::advertised_sasl_mechanisms(
                        &self.security.smtp_sasl_mechanisms,
                        self.channel_binding_available()
                    )
                ));
            }
            response.push_str(&format!("250-SIZE {}\r\n", self.security.max_message_bytes));
            // RFC 9422: the per-transaction recipient limit enforced at RCPT.
            response.push_str(&format!(
                "250-LIMITS RCPTMAX={}\r\n",
                self.max_recipients.min(999_999)
            ));
            for extension in [
                "8BITMIME",
                "CHUNKING",
                "BINARYMIME",
                "PIPELINING",
                "SMTPUTF8",
                "DSN",
            ] {
                response.push_str(&format!("250-{extension}\r\n"));
            }
            // RFC 4468 section 3: before AUTH a bare BURL says the extension
            // exists; `imap` (URLAUTH URLs) is only usable once
            // authenticated.
            if self.burl_available() {
                response.push_str("250-BURL imap\r\n");
            } else if self.service == SmtpService::Submission && self.auth_supported() {
                response.push_str("250-BURL\r\n");
            }
            // RFC 8689: REQUIRETLS is only offered on TLS-protected sessions.
            if self.encrypted {
                response.push_str("250-REQUIRETLS\r\n");
            }
            // RFC 6710 and RFC 2852 apply wherever mail may be relayed;
            // LMTP is final delivery.
            if self.service != SmtpService::Lmtp {
                response.push_str(&format!(
                    "250-MT-PRIORITY {}\r\n250-DELIVERBY {DELIVERBY_MIN_SECONDS}\r\n",
                    protocol::PRIORITY_POLICY
                ));
            }
            // RFC 1985: remote queue starting on the inbound service.
            if self.service == SmtpService::Mta {
                response.push_str("250-ETRN\r\n");
            }
            // RFC 4865: messages from authenticated senders may be held.
            if self.service == SmtpService::Submission && crate::future_release() {
                let latest = chrono::Utc::now().timestamp() + rmail_common::hold::MAX_HOLD_SECONDS;
                response.push_str(&format!(
                    "250-FUTURERELEASE {} {}\r\n",
                    rmail_common::hold::MAX_HOLD_SECONDS,
                    chrono::DateTime::from_timestamp(latest, 0)
                        .unwrap_or_default()
                        .format("%Y-%m-%dT%H:%M:%SZ")
                ));
            }
            response.push_str("250 ENHANCEDSTATUSCODES\r\n");
            response
        } else {
            // RFC 2034: HELO/EHLO replies carry no enhanced status code.
            format!("250 {} Hello {name}\r\n", server_hostname())
        };
        send(reader, response.as_bytes()).await?;
        self.reset_transaction();
        Ok(Flow::Continue)
    }

    async fn auth(&mut self, reader: &mut SmtpReader, args: &str) -> Result<Flow> {
        let Some(parsed) = protocol::parse_auth_args(args) else {
            return reply(reader, b"501 5.5.4 Invalid AUTH parameters\r\n").await;
        };
        let mechanism = parsed.mechanism.to_ascii_uppercase();
        let initial = parsed.initial_response;
        session_log!(self, "info", "authentication_attempted", { "encrypted": self.encrypted, "mechanism": protocol::logged_mechanism(&mechanism) });
        // Webmail on this host: not advertised, loopback submission only.
        if mechanism == authenticate::WEBMAIL_MECHANISM {
            let loopback = self.peer.is_some_and(|peer| peer.ip().is_loopback());
            if self.service != SmtpService::Submission || !loopback {
                return reply(
                    reader,
                    b"504 5.5.4 Unrecognized authentication mechanism\r\n",
                )
                .await;
            }
            let outcome = authenticate::handle_webmail(
                reader,
                initial,
                self.db_path.as_ref(),
                self.peer,
                std::path::Path::new(&self.mail_root),
            )
            .await;
            if outcome.disconnected {
                return Ok(Flow::Close);
            }
            if let Some(user) = outcome.authenticated_user {
                session_log!(self, "info", "authentication_succeeded", { "user": user.address(), "mechanism": authenticate::WEBMAIL_MECHANISM });
                self.signed_in(user).await;
                self.local_trusted = true;
                if self.webmail_only.take().is_none()
                    && let Some(peer) = self.peer
                {
                    crate::limits::uncount_connection_from(peer.ip());
                }
            } else if self.webmail_only.is_some() {
                return Ok(Flow::Close);
            }
            return Ok(Flow::Continue);
        }
        if !self
            .security
            .smtp_sasl_mechanisms
            .iter()
            .any(|configured| configured.eq_ignore_ascii_case(&mechanism))
        {
            return reply(
                reader,
                b"504 5.5.4 Unrecognized authentication mechanism\r\n",
            )
            .await;
        }
        if let Some(remaining) = self.peer.and_then(|peer| auth_block_remaining(peer.ip())) {
            let message = format!(
                "454 4.7.1 Too many failed auth attempts; try again in {}s\r\n",
                remaining.as_secs()
            );
            return reply(reader, message.as_bytes()).await;
        }
        // Credentials only travel over TLS (SMTPS or after STARTTLS).
        if !self.encrypted {
            return reply(
                reader,
                b"538 5.7.11 Encryption required for authentication\r\n",
            )
            .await;
        }
        let db_path = self.db_path.as_ref();
        let outcome = match mechanism.as_str() {
            "PLAIN" | "LOGIN" => {
                authenticate::handle_password(reader, &mechanism, initial, db_path, self.peer).await
            }
            "SCRAM-SHA-256" => {
                let policy = if self.scram_plus_advertised() {
                    ScramChannelBindingPolicy::OfferedButNotSelected
                } else {
                    ScramChannelBindingPolicy::NotOffered
                };
                authenticate::handle_scram(
                    reader,
                    initial,
                    db_path,
                    self.peer,
                    policy,
                    &self.channel_bindings,
                )
                .await
            }
            "SCRAM-SHA-256-PLUS" => {
                if !self.channel_binding_available() {
                    return reply(
                        reader,
                        b"504 5.5.4 SCRAM-SHA-256-PLUS requires TLS channel binding\r\n",
                    )
                    .await;
                }
                authenticate::handle_scram(
                    reader,
                    initial,
                    db_path,
                    self.peer,
                    ScramChannelBindingPolicy::Required,
                    &self.channel_bindings,
                )
                .await
            }
            "OAUTHBEARER" | "XOAUTH2" => {
                let Some(validator) = self.oauth.as_ref() else {
                    return reply(reader, b"454 4.7.0 OAuth authentication is unavailable\r\n")
                        .await;
                };
                authenticate::handle_oauth(
                    reader, &mechanism, initial, db_path, self.peer, validator,
                )
                .await
            }
            // Configuration validation only admits the mechanisms above.
            _ => return Ok(Flow::Continue),
        };
        if outcome.disconnected {
            return Ok(Flow::Close);
        }
        if let Some(user) = outcome.authenticated_user {
            session_log!(self, "info", "authentication_succeeded", { "user": user.address() });
            self.signed_in(user).await;
        }
        Ok(Flow::Continue)
    }

    /// Record a successful authentication and the addresses `user` may send
    /// as. Without a database that is only their own.
    async fn signed_in(&mut self, access: Access) {
        let user = access.address();
        self.access = Some(access);
        self.sender_addresses = vec![user.clone()];
        self.aliases_unread = self.db_path.is_some();
        self.authenticated_user = Some(user);
        self.read_aliases().await;
    }

    /// Read the aliases `authenticated_user` may send as, unless they are
    /// known.
    pub(super) async fn read_aliases(&mut self) {
        let (true, Some(db_path), Some(user)) = (
            self.aliases_unread,
            self.db_path.clone(),
            self.authenticated_user.clone(),
        ) else {
            return;
        };
        let read = tokio::task::spawn_blocking(move || {
            rmail_common::db::sender_addresses(&db_path, &user)
        })
        .await
        .unwrap_or_else(|error| Err(error.into()));
        match read {
            Ok(addresses) => {
                self.sender_addresses = addresses;
                self.aliases_unread = false;
            }
            Err(error) => {
                session_log!(self, "error", "sender_addresses_unread", { "error": format!("{error:#}") });
            }
        }
    }

    /// Whether the transaction's sender is one of the user's addresses.
    async fn sender_is_own(&self) -> Result<bool> {
        let (Some(_), Some(sender)) = (&self.authenticated_user, self.tx.mail_from.clone()) else {
            return Ok(false);
        };
        let own = self.sender_addresses.clone();
        let Some(db_path) = self.db_path.clone() else {
            return Ok(rmail_common::domain::canonicalize_mailbox_address(&sender)
                .is_ok_and(|sender| own.iter().any(|own| own.eq_ignore_ascii_case(&sender))));
        };
        tokio::task::spawn_blocking(move || {
            rmail_common::db::is_own_address(db_path, &own, &sender)
        })
        .await?
    }

    /// The reply for a sender address that is not among the user's own.
    pub(super) fn sender_refusal(&self, definite: &'static str) -> &'static str {
        if self.aliases_unread {
            "451 4.3.0 The addresses of this account cannot be looked up now"
        } else {
            definite
        }
    }

    /// End the session (with 421) when the account it signed in to, or the
    /// password it used, is no longer what it was.
    pub(super) async fn signed_out(&mut self, reader: &mut SmtpReader) -> Result<bool> {
        let (Some(access), Some(db_path)) = (&mut self.access, &self.db_path) else {
            return Ok(false);
        };
        if !access.ended(std::path::Path::new(db_path)).await {
            return Ok(false);
        }
        session_log!(self, "info", "access_ended", {});
        send(
            reader,
            b"421 4.7.0 Signed out: the account or its password has changed\r\n",
        )
        .await?;
        Ok(true)
    }

    /// Blocklist check for unauthenticated inbound (port 25) clients only.
    async fn dnsbl_listing(&self) -> Option<rmail_common::dnsbl::Listing> {
        if self.security.dnsbl_zones.is_empty() || !self.is_inbound() {
            return None;
        }
        rmail_common::dnsbl::check(
            self.peer?.ip(),
            &self.security.dnsbl_zones,
            Duration::from_millis(self.security.dnsbl_timeout_ms),
        )
        .await
    }

    async fn mail(&mut self, reader: &mut SmtpReader, args: &str) -> Result<Flow> {
        let parsed = match parse_mail_from_args(args) {
            Ok(parsed) => parsed,
            Err(protocol::EnvelopeError::UnsupportedParameter) => {
                self.tx.mail_from = None;
                self.tx.active = false;
                return reply(reader, b"555 5.5.4 Unsupported MAIL FROM parameter\r\n").await;
            }
            Err(protocol::EnvelopeError::Syntax) => {
                self.tx.mail_from = None;
                self.tx.active = false;
                session_log!(self, "debug", "mail_from_rejected", { "reason": "syntax" });
                return reply(reader, b"501 5.5.2 Syntax: MAIL FROM:<address>\r\n").await;
            }
        };
        if !self.extended_smtp && parsed.has_esmtp_parameters {
            return reply(reader, b"555 5.5.4 ESMTP parameters require EHLO\r\n").await;
        }
        if parsed.require_tls && !self.encrypted {
            return reply(
                reader,
                b"530 5.7.10 REQUIRETLS requires a TLS-protected session\r\n",
            )
            .await;
        }
        let release_at = match parsed.hold {
            None => None,
            Some(hold) => {
                if self.service != SmtpService::Submission || !crate::future_release() {
                    return reply(reader, b"555 5.5.4 Unsupported MAIL FROM parameter\r\n").await;
                }
                if self.authenticated_user.is_none() {
                    return reply(
                        reader,
                        b"530 5.7.0 Authentication required to hold messages\r\n",
                    )
                    .await;
                }
                if parsed.require_tls {
                    return reply(
                        reader,
                        b"501 5.5.4 FUTURERELEASE cannot be combined with REQUIRETLS\r\n",
                    )
                    .await;
                }
                let now = chrono::Utc::now().timestamp();
                let release_at = match hold {
                    protocol::HoldRequest::For(seconds) => now + seconds,
                    protocol::HoldRequest::Until(at) => at,
                };
                if release_at - now > rmail_common::hold::MAX_HOLD_SECONDS {
                    return reply(
                        reader,
                        b"501 5.5.4 Release time is beyond the FUTURERELEASE maximum\r\n",
                    )
                    .await;
                }
                Some(release_at)
            }
        };
        if self.service == SmtpService::Lmtp
            && (parsed.mt_priority.is_some() || parsed.deliver_by.is_some())
        {
            return reply(reader, b"555 5.5.4 Unsupported MAIL FROM parameter\r\n").await;
        }
        let deliver_by = match parsed.deliver_by {
            None => None,
            Some(by) => {
                // The deadline would run while the message is held.
                if release_at.is_some() {
                    return reply(
                        reader,
                        b"501 5.5.4 DELIVERBY cannot be combined with FUTURERELEASE\r\n",
                    )
                    .await;
                }
                // RFC 2852 section 3: below min-by-time is a permanent 55z.
                if by.mode == DeliverByMode::Return && by.seconds < DELIVERBY_MIN_SECONDS {
                    let line = format!(
                        "555 5.5.4 BY time is below the minimum of {DELIVERBY_MIN_SECONDS} seconds\r\n"
                    );
                    return reply(reader, line.as_bytes()).await;
                }
                Some(DeliverBy {
                    deadline: chrono::Utc::now().timestamp() + by.seconds,
                    mode: by.mode,
                    trace: by.trace,
                })
            }
        };
        // RFC 6710 section 4.1: only trusted (authenticated) clients may
        // raise a message's priority; anyone may lower it. Held messages are
        // released through submission later and go at normal priority.
        let mt_priority = parsed.mt_priority.map(|requested| {
            let mut assigned = protocol::mixer_priority(requested);
            if (self.authenticated_user.is_none() && assigned > 0) || release_at.is_some() {
                assigned = 0;
            }
            (requested, assigned)
        });
        if parsed.auth_mailbox.is_some() && !self.auth_supported() {
            return reply(
                reader,
                b"555 5.5.4 AUTH parameter requires the AUTH extension\r\n",
            )
            .await;
        }
        if parsed
            .declared_size
            .is_some_and(|size| size > self.security.max_message_bytes)
        {
            return reply(reader, b"552 5.3.4 Message size exceeds fixed maximum\r\n").await;
        }
        if let Some(listing) = self.dnsbl_listing().await {
            session_log!(self, "warn", "client_rejected_by_dnsbl", { "zone": listing.zone, "code": listing.code.to_string() });
            self.tx.mail_from = None;
            self.tx.active = false;
            let line = format!(
                "554 5.7.1 Service unavailable; client host blocked using {}\r\n",
                listing.zone
            );
            return reply(reader, line.as_bytes()).await;
        }
        self.tx.declared_size = parsed.declared_size.unwrap_or(0);
        self.tx.body = parsed.body;
        self.tx.smtp_utf8 = parsed.smtp_utf8;
        self.tx.require_tls = parsed.require_tls;
        self.tx.release_at = release_at;
        self.tx.mt_priority = mt_priority.map(|(_, assigned)| assigned);
        self.tx.deliver_by = deliver_by;
        // RFC 4954 section 5: an AUTH= mailbox from a client that is not
        // authenticated (or that names someone else) is not trusted and is
        // handled as AUTH=<>, so it is never propagated.
        self.tx.auth_submitter = match (parsed.auth_mailbox, self.authenticated_user.as_deref()) {
            (Some(Some(mailbox)), Some(user)) if mailbox.eq_ignore_ascii_case(user) => {
                Some(mailbox)
            }
            _ => None,
        };
        self.tx.dsn = DsnOptions {
            envelope_id: parsed.dsn_envelope_id,
            return_content: parsed.dsn_return,
            ..DsnOptions::default()
        };
        self.generation = self.generation.wrapping_add(1);
        self.tx.mail_from = parsed.sender;
        if self.submitting() {
            self.read_aliases().await;
            let sender_matches_identity = match self.sender_is_own().await {
                Ok(own) => own,
                Err(error) => {
                    session_log!(self, "error", "sender_lookup_failed", { "error": format!("{error:#}") });
                    self.tx.mail_from = None;
                    self.tx.active = false;
                    return reply(reader, b"451 4.3.0 Temporary local error\r\n").await;
                }
            };
            let user = self.authenticated_user.as_deref();
            if !sender_matches_identity {
                self.tx.mail_from = None;
                self.tx.active = false;
                let refusal =
                    self.sender_refusal("553 5.7.1 Sender address not owned by authenticated user");
                return reply(reader, format!("{refusal}\r\n").as_bytes()).await;
            }
            if user.is_some_and(|user| {
                !submission_quota_available(user, self.security.submission_max_messages_per_minute)
            }) {
                self.tx.mail_from = None;
                self.tx.active = false;
                return reply(
                    reader,
                    b"452 4.7.0 Submission message rate limit exceeded\r\n",
                )
                .await;
            }
            if let Some(limit) = user.and_then(|user| {
                sender_limit_reached(
                    user,
                    self.security.submission_max_messages_per_user_per_day,
                    self.security.submission_max_messages_per_domain_per_hour,
                )
            }) {
                self.tx.mail_from = None;
                self.tx.active = false;
                let line: &[u8] = match limit {
                    SenderLimit::UserDaily => {
                        b"452 4.7.0 Daily submission limit exceeded for this account\r\n"
                    }
                    SenderLimit::DomainHourly => {
                        b"452 4.7.0 Hourly submission limit exceeded for this domain\r\n"
                    }
                };
                return reply(reader, line).await;
            }
        }
        self.tx.active = true;
        self.tx.bdat_buffer = Vec::new();
        self.tx.memory = Reservation::new(self.memory_client());
        self.tx.pace = None;
        self.tx.bdat_started = false;
        self.tx.rcpts.clear();
        self.tx.groups.clear();
        session_log!(self, "debug", "mail_from_accepted", { "mail_from": self.tx.mail_from, "auth_submitter": self.tx.auth_submitter, "mt_priority_requested": mt_priority.map(|(requested, _)| requested), "mt_priority": self.tx.mt_priority, "deliver_by": self.tx.deliver_by.map(|by| by.encode()) });
        match mt_priority {
            // RFC 6710 section 4.1: a changed priority is reported with
            // X.3.6, the reply text starting with the new value.
            Some((requested, assigned)) if requested != assigned => {
                let line = format!(
                    "250 2.3.6 {assigned} Sender OK; priority changed under the {} policy\r\n",
                    protocol::PRIORITY_POLICY
                );
                reply(reader, line.as_bytes()).await
            }
            _ => reply(reader, b"250 2.1.0 Sender OK\r\n").await,
        }
    }

    async fn starttls(&mut self, reader: &mut SmtpReader) -> Result<Flow> {
        let Some(acceptor) = self.tls_ctx.clone() else {
            return reply(reader, b"454 4.7.0 TLS not available\r\n").await;
        };
        // RFC 3207: commands pipelined after STARTTLS must not survive the upgrade.
        if !reader.buffer().is_empty() {
            return reply(
                reader,
                b"554 5.5.1 Client did not wait for STARTTLS reply before sending more data\r\n",
            )
            .await;
        }
        send(reader, b"220 2.0.0 Ready to start TLS\r\n").await?;
        self.trace.set_message_id(None);
        Ok(Flow::StartTls(acceptor))
    }

    /// Final reply for a message: one line, or one per RCPT group for LMTP.
    async fn complete_message(&self, reader: &mut SmtpReader, status: &str) -> Result<()> {
        write_message_completion(reader.get_mut(), self.service, &self.tx.groups, status).await?;
        Ok(())
    }

    /// Reject the message with `status` and abandon the transaction.
    async fn fail_message(&mut self, reader: &mut SmtpReader, status: &str) -> Result<Flow> {
        self.record_refusal(status);
        self.complete_message(reader, status).await?;
        self.abort_transaction();
        Ok(Flow::Continue)
    }
}

async fn write_message_completion<W: AsyncWrite + Unpin>(
    writer: &mut W,
    service: SmtpService,
    recipient_groups: &[RecipientGroup],
    status: &str,
) -> std::io::Result<()> {
    if service == SmtpService::Lmtp {
        for group in recipient_groups {
            writer
                .write_all(format!("{status} <{}>\r\n", group.given).as_bytes())
                .await?;
        }
    } else {
        writer.write_all(format!("{status}\r\n").as_bytes()).await?;
    }
    writer.flush().await
}
