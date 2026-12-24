//! One IMAP connection.
//!
//! [`process_stream_inner`] reads command lines (inlining textual literals),
//! enforces framing, rate and state rules, and dispatches to handlers:
//! [`auth`] (CAPABILITY, LOGIN, AUTHENTICATE), [`mailboxes`] (SELECT, LIST,
//! STATUS, APPEND, ...) and [`messages`] (FETCH, STORE, SEARCH, UID, IDLE,
//! ...). The command implementations themselves live in `crate::commands`.

mod auth;
mod mailboxes;
mod messages;

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use rmail_common::access::Access;
use rmail_common::auth::ChannelBindings;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

use crate::input::{
    BoundedLine, CommandLiteralError, Settled, read_bounded_line, read_textual_command_literals,
    trailing_literal_marker,
};
use crate::mailbox::{self, SelectedMailbox};
use crate::transport::{self, AsyncStream, RawStream, SwitchableStream};
use crate::{
    MAX_ANNOTATION_LITERAL_BYTES, MAX_LINE_BYTES, MAX_LITERAL_BYTES, auth as sasl, commands,
    parser, response, state, tls,
};

pub(crate) use crate::input::ImapReader;

/// Sent before closing an inactive session (RFC 3501 §5.4).
pub(crate) const AUTOLOGOUT_BYE: &[u8] = b"* BYE Autologout; idle for too long\r\n";

/// Sent before closing a session whose sign-in no longer holds.
pub(crate) const SIGNED_OUT_BYE: &[u8] =
    b"* BYE Signed out: the account or its password has changed\r\n";

/// Result of reading one command line.
enum Line {
    Command(Vec<u8>),
    /// An error reply was sent; read the next line.
    Skip,
    /// The client is gone or the stream can no longer be trusted.
    End,
}

/// What the read loop does after a command.
enum Flow {
    Continue,
    Close,
}

/// A parsed command line.
struct Invocation<'a> {
    tag: &'a str,
    /// Upper-case command name, used in logs and some replies.
    name: String,
    args: &'a str,
    command: &'a parser::Command,
}

/// What a session may go on using: the user's account, and the account whose
/// shared mailbox is selected.
#[derive(Default)]
pub(crate) struct SignIns {
    user: Option<Access>,
    owner: Option<Access>,
}

impl SignIns {
    /// Whether either is no longer what it was: its password changed, an app
    /// password was removed, or the account was (see [`Access`]). Cheap
    /// enough to ask before every command.
    pub(crate) async fn ended(&mut self, db_path: Option<&str>) -> bool {
        let Some(db) = db_path.map(Path::new) else {
            return false;
        };
        for access in [&mut self.user, &mut self.owner].into_iter().flatten() {
            if access.ended(db).await {
                return true;
            }
        }
        false
    }
}

struct Session {
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    /// The stream is TLS-protected (IMAPS or after STARTTLS).
    encrypted: bool,
    /// Channel-binding data of the TLS connection (SCRAM-SHA-256-PLUS).
    channel_bindings: ChannelBindings,
    auth_policy: Arc<sasl::AuthPolicy>,
    state: state::SessionState,
    /// What the user signed in with; the session ends with it.
    access: SignIns,
    selected: Option<SelectedMailbox>,
    /// The active `NOTIFY SET`, if any (RFC 5465).
    notify: Option<commands::notify::Notifier>,
    /// CONTEXT=SEARCH/SORT updating contexts (RFC 5267).
    contexts: commands::context::UpdateContexts,
    command_times: VecDeque<Instant>,
}

#[cfg(test)]
pub(crate) async fn process_stream(
    stream: Box<dyn RawStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    session_encrypted: bool,
) -> Result<()> {
    process_stream_with_policy(
        stream,
        mail_root,
        tls_ctx,
        db_path,
        peer,
        session_encrypted,
        Arc::new(sasl::AuthPolicy::default()),
    )
    .await
}

pub(crate) async fn process_stream_with_policy(
    stream: Box<dyn RawStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    session_encrypted: bool,
    auth_policy: Arc<sasl::AuthPolicy>,
) -> Result<()> {
    process_stream_inner(
        stream,
        mail_root,
        tls_ctx,
        db_path,
        peer,
        session_encrypted,
        true,
        auth_policy,
    )
    .await
}

/// Run a session on a stream whose TLS handshake (IMAPS) already completed;
/// `channel_bindings` come from that TLS connection.
pub(crate) async fn process_tls_stream(
    stream: Box<dyn RawStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    channel_bindings: ChannelBindings,
    auth_policy: Arc<sasl::AuthPolicy>,
) -> Result<()> {
    run_session(
        stream,
        mail_root,
        tls_ctx,
        db_path,
        peer,
        true,
        true,
        auth_policy,
        Some(channel_bindings),
    )
    .await
}

// `session_encrypted` is true for IMAPS and after STARTTLS; password
// mechanisms are refused on plaintext sessions. `peer` keys the per-address
// authentication lockout.
pub(crate) async fn process_stream_inner(
    stream: Box<dyn RawStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    session_encrypted: bool,
    send_greeting: bool,
    auth_policy: Arc<sasl::AuthPolicy>,
) -> Result<()> {
    run_session(
        stream,
        mail_root,
        tls_ctx,
        db_path,
        peer,
        session_encrypted,
        send_greeting,
        auth_policy,
        None,
    )
    .await
}

/// `channel_bindings` is `None` when the caller has no TLS connection at
/// hand; an encrypted session then only offers tls-server-end-point from
/// the configured certificate.
async fn run_session(
    stream: Box<dyn RawStream + Send + 'static>,
    mail_root: String,
    tls_ctx: Option<Arc<tls::TlsContext>>,
    db_path: Option<String>,
    peer: Option<SocketAddr>,
    session_encrypted: bool,
    send_greeting: bool,
    auth_policy: Arc<sasl::AuthPolicy>,
    channel_bindings: Option<ChannelBindings>,
) -> Result<()> {
    let channel_bindings = match channel_bindings {
        Some(bindings) => bindings,
        None if session_encrypted => ChannelBindings {
            tls_server_end_point: tls_ctx
                .as_ref()
                .map(|context| context.server_end_point.clone()),
            tls_exporter: None,
        },
        None => ChannelBindings::default(),
    };
    let stream: Box<dyn AsyncStream + Send + 'static> = Box::new(SwitchableStream::new(stream));
    let mut reader = ImapReader::new(stream);
    let mut session = Session {
        mail_root,
        tls_ctx,
        db_path,
        peer,
        encrypted: session_encrypted,
        channel_bindings,
        auth_policy,
        state: state::SessionState::default(),
        access: SignIns::default(),
        selected: None,
        notify: None,
        contexts: Default::default(),
        command_times: VecDeque::new(),
    };
    imap_log!("info", "session_started", { "peer": session.peer_label(), "encrypted": session_encrypted, "tls_configured": session.tls_ctx.is_some() });
    if send_greeting {
        let phase = if session_encrypted {
            response::CapabilityPhase::NotAuthenticatedTls
        } else {
            response::CapabilityPhase::NotAuthenticatedPlain
        };
        let caps = session.capabilities(phase);
        imap_log!("info", "greeting_sent", { "peer": session.peer_label(), "encrypted": session_encrypted, "capabilities": caps });
        write(&mut reader, response::greeting(&caps).as_bytes()).await?;
    }

    loop {
        let timeouts = session.auth_policy.timeouts();
        let autologout = if session.state.authenticated_mailbox.is_some() {
            timeouts.authenticated
        } else {
            timeouts.unauthenticated
        };
        reader.patience = autologout;
        let read = tokio::time::timeout(autologout, session.next_command(&mut reader)).await;
        let line = match read {
            Ok(result) => match result? {
                Line::Command(line) => line,
                Line::Skip => continue,
                Line::End => break,
            },
            Err(_) => {
                imap_log!("info", "session_closed", { "peer": session.peer_label(), "encrypted": session.encrypted, "reason": "autologout" });
                let _ = write(&mut reader, AUTOLOGOUT_BYE).await;
                break;
            }
        };
        let Ok(input) = std::str::from_utf8(&line) else {
            write(&mut reader, b"* BAD Command line is not valid UTF-8\r\n").await?;
            continue;
        };
        let input = input.trim_end_matches(['\r', '\n']);
        if input.is_empty() {
            continue;
        }
        if session.signed_out(&mut reader).await? {
            break;
        }
        if !session.within_command_rate() {
            write(&mut reader, b"* BYE Command rate limit exceeded\r\n").await?;
            break;
        }
        let request = match parser::parse_request_line(input) {
            Ok(request) => request,
            Err(error) => {
                let tag = input
                    .split([' ', '\t'])
                    .next()
                    .filter(|tag| parser::valid_tag(tag))
                    .unwrap_or("*");
                write(
                    &mut reader,
                    format!("{tag} BAD Invalid command framing: {error:?}\r\n").as_bytes(),
                )
                .await?;
                continue;
            }
        };
        let _command_timer = rmail_common::metrics::imap_command_timer();
        let call = Invocation {
            tag: request.tag,
            name: request.command_name().to_string(),
            args: request.raw_args(),
            command: &request.command,
        };
        let logged = logged_command(&request, session.state.authenticated_mailbox.is_some());
        imap_log!("info", "command_received", { "peer": session.peer_label(), "encrypted": session.encrypted, "tag": logged.tag, "command": logged.name, "args": logged.args, "authenticated": session.state.authenticated_mailbox.is_some(), "selected": session.state.selected_mailbox.is_some() });
        let spec = commands::command_spec(call.command);
        if let Some(reason) = commands::preflight(
            spec,
            commands::SessionContext {
                authenticated: session.state.authenticated_mailbox.is_some(),
                selected: session.state.selected_mailbox.is_some(),
                encrypted: session.encrypted,
            },
        ) {
            write(
                &mut reader,
                format!("{} {}\r\n", call.tag, reason).as_bytes(),
            )
            .await?;
            continue;
        }
        // RFC 9586 §3.2: FETCH, STORE, SEARCH, COPY, MOVE (and SORT and
        // THREAD, §3.8) are refused before any synchronization.
        if session.state.uidonly_enabled() && spec.is_some_and(|spec| spec.uses_sequences) {
            let response = response::Response::new()
                .status(commands::uid_required(call.tag))
                .encode();
            write(&mut reader, response.as_bytes()).await?;
            continue;
        }
        if call.command.requires_empty_arguments() && !call.args.is_empty() {
            write(
                &mut reader,
                format!("{} BAD Invalid {} arguments\r\n", call.tag, call.name).as_bytes(),
            )
            .await?;
            continue;
        }
        if let Some(spec) = spec
            && spec.needs_mailbox_sync()
            && session.selected.is_some()
        {
            let options = session.sync_options(spec.allows_expunge());
            let synchronized = unless_busy(
                sync_selected_mailbox(
                    &mut reader,
                    &session.mail_root,
                    &mut session.selected,
                    &mut session.contexts,
                    options,
                )
                .await,
            )?;
            if !synchronized && !goes_on_unsynchronized(call.command) {
                let response = response::Response::new()
                    .status(
                        response::StatusLine::tagged(
                            call.tag,
                            response::Status::No,
                            "The mailbox is busy, try again later",
                        )
                        .with_code("UNAVAILABLE"),
                    )
                    .encode();
                session
                    .respond(&mut reader, call.tag, &call.name, response)
                    .await?;
                continue;
            }
        }

        // STARTTLS consumes the reader, so it is handled here.
        if matches!(call.command, parser::Command::StartTls) {
            imap_log!("info", "starttls_started", { "peer": session.peer_label() });
            match transport::start_tls(reader, call.tag, session.tls_ctx.clone()).await {
                Ok(transport::StartTlsOutcome::Rejected(returned)) => {
                    reader = returned;
                    continue;
                }
                Ok(transport::StartTlsOutcome::Upgraded(tls_stream, bindings)) => {
                    imap_log!("info", "starttls_succeeded", { "peer": session.peer_label() });
                    // RFC 3501: no greeting after STARTTLS; state starts over.
                    return Box::pin(run_session(
                        tls_stream,
                        session.mail_root,
                        session.tls_ctx,
                        session.db_path,
                        session.peer,
                        true,
                        false,
                        session.auth_policy,
                        Some(bindings),
                    ))
                    .await;
                }
                Err(error) => {
                    imap_log!("error", "starttls_failed", { "peer": session.peer_label(), "error": error.to_string() });
                    return Err(error);
                }
            }
        }

        match session.dispatch(&mut reader, &call).await? {
            Flow::Continue => session.report_context_updates(&mut reader).await?,
            // It said goodbye, so nothing more comes.
            Flow::Close if matches!(call.command, parser::Command::Logout) => return Ok(()),
            Flow::Close => break,
        }
    }
    rmail_common::net::close(&mut *reader).await;
    Ok(())
}

/// RFC 9585: how often a long-running command says it is still working.
const PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// Run `work`, sending `* OK [INPROGRESS ("tag" NIL NIL)]` every
/// [`PROGRESS_INTERVAL`] until it finishes so clients do not time out. The
/// work is not counted, which RFC 9585 allows (both details NIL).
async fn with_progress<T>(
    reader: &mut ImapReader,
    tag: &str,
    work: impl std::future::Future<Output = T>,
) -> Result<T> {
    tokio::pin!(work);
    let start = tokio::time::Instant::now() + PROGRESS_INTERVAL;
    let mut ticker = tokio::time::interval_at(start, PROGRESS_INTERVAL);
    // The tag is NIL when it cannot appear inside a quoted response code.
    let tag = if tag.contains(['"', '\\', ']']) {
        "NIL".to_string()
    } else {
        format!("\"{tag}\"")
    };
    loop {
        tokio::select! {
            output = &mut work => return Ok(output),
            _ = ticker.tick() => {
                write(
                    reader,
                    format!("* OK [INPROGRESS ({tag} NIL NIL)] Still working\r\n").as_bytes(),
                )
                .await?;
            }
        }
    }
}

/// Write bytes to the client and flush.
async fn write(reader: &mut ImapReader, bytes: &[u8]) -> Result<()> {
    let writer = reader.get_mut();
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

impl Session {
    fn peer_label(&self) -> Option<String> {
        self.peer.map(|address| address.to_string())
    }

    fn capabilities(&self, phase: response::CapabilityPhase) -> String {
        // Before TLS the flag means "STARTTLS can be offered"; on a TLS
        // session it means "channel binding (SCRAM-*-PLUS) can be offered".
        let transport_feature = if phase == response::CapabilityPhase::NotAuthenticatedTls {
            self.channel_bindings.is_available()
        } else {
            self.tls_ctx.is_some()
        };
        let tokens = response::capability_tokens_with_policy(
            phase,
            transport_feature,
            self.auth_policy.as_ref(),
        );
        if phase != response::CapabilityPhase::NotAuthenticatedPlain || self.plaintext_sign_in() {
            return tokens;
        }
        let tokens = tokens
            .split(' ')
            .filter(|token| !token.starts_with("AUTH="));
        tokens.collect::<Vec<_>>().join(" ")
    }

    fn plaintext_sign_in(&self) -> bool {
        self.auth_policy
            .plaintext_sign_in(self.tls_ctx.is_some(), self.peer)
    }

    /// Whether this session advertises SCRAM-SHA-256-PLUS; a plain
    /// SCRAM-SHA-256 client that says it supports channel binding (`y`) is
    /// then being downgraded (RFC 5802 §6).
    fn scram_plus_advertised(&self) -> bool {
        self.encrypted
            && self
                .auth_policy
                .advertised_mechanisms(true, self.channel_bindings.is_available())
                .any(|mechanism| mechanism.channel_binding_required)
    }

    /// The authenticated account. Preflight guarantees it for commands that
    /// need it.
    fn address(&self) -> &str {
        self.state
            .authenticated_mailbox
            .as_deref()
            .expect("preflight requires authentication")
    }

    fn selected(&self) -> &SelectedMailbox {
        self.selected
            .as_ref()
            .expect("preflight requires selected mailbox")
    }

    fn set_authenticated(&mut self, access: Option<Access>) {
        if let Some(access) = access {
            self.state.authenticated_mailbox = Some(access.address());
            self.access.user = Some(access);
        }
    }

    /// Watch the account that owns the selected mailbox, when it is shared.
    async fn watch_owner(&mut self) {
        let owner = self
            .selected
            .as_ref()
            .map(|selected| format!("{}@{}", selected.local, selected.domain))
            .filter(|owner| !owner.eq_ignore_ascii_case(self.address()));
        self.access.owner = match owner {
            Some(owner) => sasl::lookup_mailbox(self.db_path.as_ref(), &owner)
                .await
                .ok()
                .flatten()
                .map(|mailbox| Access::to(&mailbox)),
            None => None,
        };
    }

    /// End the session when the sign-in no longer holds.
    async fn signed_out(&mut self, reader: &mut ImapReader) -> Result<bool> {
        if !self.access.ended(self.db_path.as_deref()).await {
            return Ok(false);
        }
        imap_log!("info", "session_closed", { "peer": self.peer_label(), "encrypted": self.encrypted, "reason": "access_ended" });
        let _ = write(reader, SIGNED_OUT_BYE).await;
        Ok(true)
    }

    fn clear_selection(&mut self) {
        self.selected = None;
        self.access.owner = None;
        self.state.selected_mailbox = None;
        self.contexts.clear();
    }

    /// ADDTO/REMOVEFROM for changes the last command made to the selected
    /// mailbox view (STORE, implicit \Seen, ...). Changes by others are
    /// reported with the synchronization that discovers them.
    async fn report_context_updates(&mut self, reader: &mut ImapReader) -> Result<()> {
        if self.contexts.is_empty() {
            return Ok(());
        }
        let output = self
            .contexts
            .refresh(self.selected.as_ref(), self.state.imap4rev2_enabled())
            .await?;
        if !output.is_empty() {
            write(reader, output.as_bytes()).await?;
        }
        Ok(())
    }

    /// Read the next command line. With NOTIFY active, changes are reported
    /// while the client is quiet.
    async fn next_command(&mut self, reader: &mut ImapReader) -> Result<Line> {
        // Whatever became of the last command, its data is not a command.
        let bye: &[u8] = match reader.settle(self.literal_limit()).await? {
            Settled::Clean => b"",
            Settled::TooLarge => b"* BYE The refused command has too much data to go on\r\n",
            Settled::TooSlow => b"* BYE The data of the refused command takes too long\r\n",
        };
        if !bye.is_empty() {
            imap_log!("info", "session_closed", { "peer": self.peer_label(), "encrypted": self.encrypted, "reason": "refused_data" });
            write(reader, bye).await?;
            return Ok(Line::End);
        }
        while self.notify.is_some() {
            let input = tokio::time::timeout(commands::notify::POLL_INTERVAL, reader.fill_buf());
            if input.await.is_ok() {
                // Input, end of stream or an error: read_command handles it.
                break;
            }
            if self.signed_out(reader).await? {
                return Ok(Line::End);
            }
            self.poll_notifications(reader).await?;
        }
        self.read_command(reader).await
    }

    /// What the literals of one command may add up to.
    fn literal_limit(&self) -> usize {
        match self.state.authenticated_mailbox {
            Some(_) => rmail_common::message_size::max_stored_bytes(),
            None => MAX_LITERAL_BYTES,
        }
    }

    /// Read one command line and any textual literals it announces.
    async fn read_command(&self, reader: &mut ImapReader) -> Result<Line> {
        let line = match read_bounded_line(reader, MAX_LINE_BYTES).await {
            Ok(BoundedLine::Line(line)) => line,
            Ok(BoundedLine::Eof) => {
                imap_log!("info", "session_closed", { "peer": self.peer_label(), "encrypted": self.encrypted, "reason": "client_eof" });
                return Ok(Line::End);
            }
            Ok(BoundedLine::TooLong) => {
                write(reader, b"* BAD Command line too long\r\n").await?;
                return Ok(Line::Skip);
            }
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
                imap_log!("info", "session_closed", { "peer": self.peer_label(), "encrypted": self.encrypted, "reason": "missing_tls_close_notify" });
                return Ok(Line::End);
            }
            Err(error) => {
                imap_log!("error", "session_read_failed", { "peer": self.peer_label(), "encrypted": self.encrypted, "error": error.to_string() });
                return Err(error.into());
            }
        };
        // APPEND and REPLACE stream their own literals; other commands get
        // them inlined.
        if streams_own_literals(&line) || trailing_literal_marker(&line).is_none() {
            return Ok(Line::Command(line));
        }
        // Messages may be larger, but these stay in memory.
        let mut words = line.split(u8::is_ascii_whitespace);
        let sets_metadata = words.nth(1).is_some_and(|name| {
            self.state.authenticated_mailbox.is_some() && name.eq_ignore_ascii_case(b"SETMETADATA")
        });
        let limit = match sets_metadata {
            true => MAX_ANNOTATION_LITERAL_BYTES,
            false => MAX_LITERAL_BYTES,
        };
        // A client waits for the answer to its own command.
        let tag = line.split(u8::is_ascii_whitespace).next();
        let tag = tag.and_then(|tag| std::str::from_utf8(tag).ok());
        let tag = tag.filter(|tag| parser::valid_tag(tag) && tag.len() <= 1024);
        let tag = tag.unwrap_or("*").to_string();
        let literals = read_textual_command_literals(reader, line, MAX_LINE_BYTES, limit).await;
        let rejection = match literals {
            Ok(line) => return Ok(Line::Command(line)),
            Err(CommandLiteralError::Eof) => return Ok(Line::End),
            Err(CommandLiteralError::Io) => return Err(anyhow!("command literal read error")),
            Err(CommandLiteralError::TooLarge) => "Command literal too large",
            Err(CommandLiteralError::Literal8) => "Literal8 is not valid for this command",
            Err(CommandLiteralError::InvalidUtf8) => "Textual command literal is not valid UTF-8",
        };
        write(reader, format!("{tag} BAD {rejection}\r\n").as_bytes()).await?;
        Ok(Line::Skip)
    }

    /// Sliding one-minute command budget per session.
    fn within_command_rate(&mut self) -> bool {
        let now = Instant::now();
        while self
            .command_times
            .front()
            .is_some_and(|timestamp| now.duration_since(*timestamp) >= Duration::from_secs(60))
        {
            self.command_times.pop_front();
        }
        if self.command_times.len() >= self.auth_policy.max_commands_per_minute() {
            return false;
        }
        self.command_times.push_back(now);
        true
    }

    async fn dispatch(&mut self, reader: &mut ImapReader, call: &Invocation<'_>) -> Result<Flow> {
        use parser::Command;
        match call.command {
            Command::Capability => self.capability(reader, call).await,
            Command::Compress => {
                transport::enable_deflate(reader, call.tag, call.args).await?;
                Ok(Flow::Continue)
            }
            Command::Login => self.login(reader, call).await,
            Command::Authenticate => self.authenticate(reader, call).await,
            Command::Noop => {
                self.send(
                    reader,
                    commands::basic::completed(call.tag, "NOOP").encode(),
                )
                .await
            }
            Command::Check => {
                self.send(reader, commands::session::check(call.tag).response.encode())
                    .await
            }
            Command::Logout => {
                write(
                    reader,
                    commands::basic::logout(call.tag).encode().as_bytes(),
                )
                .await?;
                Ok(Flow::Close)
            }
            Command::Id => self.id(reader, call).await,
            Command::Namespace => self.namespace(reader, call).await,
            Command::Enable => self.enable(reader, call).await,
            Command::GetQuota | Command::GetQuotaRoot | Command::SetQuota => {
                self.quota(reader, call).await
            }
            Command::GetMetadata | Command::SetMetadata => self.metadata(reader, call).await,
            Command::SetAcl
            | Command::DeleteAcl
            | Command::GetAcl
            | Command::ListRights
            | Command::MyRights => self.acl(reader, call).await,
            Command::GenUrlAuth | Command::UrlFetch | Command::ResetKey => {
                self.urlauth(reader, call).await
            }
            Command::Notify => self.notify(reader, call).await,
            Command::CancelUpdate => {
                let response =
                    commands::context::cancel_update(call.tag, call.args, &mut self.contexts);
                self.respond(reader, call.tag, &call.name, response.encode())
                    .await
            }
            Command::Unselect => self.unselect(reader, call).await,
            Command::Unauthenticate => {
                // RFC 8437: back to the not-authenticated state as if the
                // connection were new; TLS and compression stay active.
                let account = self.state.authenticated_mailbox.clone();
                self.clear_selection();
                self.state = state::SessionState::default();
                self.notify = None;
                imap_log!("info", "unauthenticated", { "peer": self.peer_label(), "mailbox": account });
                self.send(
                    reader,
                    commands::basic::completed(call.tag, "UNAUTHENTICATE").encode(),
                )
                .await
            }
            Command::Append => self.append(reader, call).await,
            Command::Replace => {
                self.replace(reader, call.tag, &call.name, call.args, false)
                    .await
            }
            Command::List { .. } | Command::Lsub => self.list(reader, call).await,
            Command::Create | Command::Delete | Command::Rename | Command::Subscribe { .. } => {
                self.manage_mailbox(reader, call).await
            }
            Command::Select { .. } => self.select(reader, call).await,
            Command::Status => self.status(reader, call).await,
            Command::Fetch => self.fetch(reader, call.tag, call.args, false).await,
            Command::Copy | Command::Move => {
                self.transfer(reader, call.tag, &call.name, call.args, false)
                    .await
            }
            Command::Uid { command } => self.uid(reader, call, command.as_str()).await,
            Command::Search => self.search(reader, call.tag, call.args, false).await,
            Command::Thread => self.thread(reader, call.tag, call.args, false).await,
            Command::Sort => self.sort(reader, call.tag, call.args, false).await,
            Command::Store => self.store(reader, call.tag, call.args, false).await,
            Command::Expunge | Command::Close => self.expunge(reader, call).await,
            Command::Idle => self.idle(reader, call).await,
            Command::StartTls => unreachable!("STARTTLS is handled by the read loop"),
            Command::Unknown { .. } => {
                // What it was is in `command_received`, as far as it may be logged.
                imap_log!("warn", "unsupported_command", { "peer": self.peer_label(), "selected_mailbox": mailbox::selected_mailbox_for_log(&self.selected) });
                self.send(reader, commands::basic::unknown(call.tag).encode())
                    .await
            }
        }
    }

    /// Write an encoded response.
    async fn send(&self, reader: &mut ImapReader, response: String) -> Result<Flow> {
        write(reader, response.as_bytes()).await?;
        Ok(Flow::Continue)
    }

    /// Log and write an encoded response.
    async fn respond(
        &self,
        reader: &mut ImapReader,
        tag: &str,
        command: &str,
        response: String,
    ) -> Result<Flow> {
        response::log_imap_response(self.peer, tag, command, &response);
        self.send(reader, response).await
    }

    /// How untagged updates are reported in this session.
    fn sync_options(&self, allow_expunge: bool) -> mailbox::SyncOptions {
        mailbox::SyncOptions {
            allow_expunge,
            qresync: self.state.feature_enabled("QRESYNC"),
            condstore: self.state.condstore_enabled(),
            imap4rev2: self.state.imap4rev2_enabled(),
            uidonly: self.state.uidonly_enabled(),
        }
    }

    /// Mirror the account quota from the database before commands that add
    /// messages or report usage. While a database is busy, the one mirrored
    /// before counts.
    async fn sync_quota(&self) -> Result<()> {
        unless_busy(
            sync_account_storage_quota(&self.mail_root, self.address(), self.db_path.as_deref())
                .await,
        )?;
        Ok(())
    }
}

/// Whether a command line is an APPEND, REPLACE or UID REPLACE, whose
/// message literal the command handler reads itself.
fn streams_own_literals(line: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let mut words = line.split_ascii_whitespace().skip(1);
    match words.next() {
        Some(command) if command.eq_ignore_ascii_case("APPEND") => true,
        Some(command) if command.eq_ignore_ascii_case("REPLACE") => true,
        Some(command) if command.eq_ignore_ascii_case("UID") => words
            .next()
            .is_some_and(|sub| sub.eq_ignore_ascii_case("REPLACE")),
        _ => false,
    }
}

const NOT_LOGGED: &str = "[not logged]";

/// What the log says about a command line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LoggedCommand {
    pub(crate) tag: String,
    pub(crate) name: String,
    pub(crate) args: String,
}

/// Leave out of the log whatever could be a password. That is not only what
/// follows LOGIN: a client may misspell the command, forget the tag, or go on
/// with the next line after a refused literal, and then any word of the line
/// can be one.
pub(crate) fn logged_command(
    request: &parser::RequestLine<'_>,
    authenticated: bool,
) -> LoggedCommand {
    use parser::Command;
    let name = request.command_name();
    let args = request.raw_args();
    let known = !matches!(request.command, Command::Unknown { .. });
    let args_known = !matches!(
        request.command,
        Command::Unknown { .. }
            | Command::Uid {
                command: parser::UidCommand::Unknown(_)
            }
    ) && !request.command.requires_empty_arguments();
    let secret = matches!(
        request.command,
        Command::Login | Command::Authenticate | Command::UrlFetch
    );
    LoggedCommand {
        // The words of an unknown command may be anything, and before the
        // client has signed in a password is likely.
        tag: if known {
            response::logged_tag(request.tag).to_string()
        } else {
            NOT_LOGGED.to_string()
        },
        name: if known || (authenticated && is_plain_word(name)) {
            name.to_string()
        } else {
            NOT_LOGGED.to_string()
        },
        args: if args.is_empty() {
            String::new()
        } else if !args_known {
            format!("[{} bytes]", args.len())
        } else if secret || !authenticated {
            NOT_LOGGED.to_string()
        } else {
            args.to_string()
        },
    }
}

/// Like the name of a command: a short word of letters and hyphens.
fn is_plain_word(word: &str) -> bool {
    (1..=20).contains(&word.len())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || byte == b'-')
}

/// Whether `result` was reached: false when a database was busy, which must not
/// end the connection. What there is to report is reported the next time.
pub(crate) fn unless_busy(result: Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if rmail_common::sqlite_pool::is_busy(&error) => {
            imap_log!("warn", "mailbox_busy", { "error": format!("{error:#}") });
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Commands that do without the latest state of the mailbox: they only report
/// it (NOOP, CHECK), look again themselves (IDLE, CLOSE), or are followed by a
/// message that has to be read first (REPLACE).
fn goes_on_unsynchronized(command: &parser::Command) -> bool {
    use parser::{Command, UidCommand};
    matches!(
        command,
        Command::Noop
            | Command::Check
            | Command::Idle
            | Command::Close
            | Command::Replace
            | Command::Uid {
                command: UidCommand::Replace
            }
    )
}

/// Send untagged updates (EXISTS, EXPUNGE, FETCH FLAGS) for changes made by
/// other sessions or deliveries, with the ESEARCH ADDTO/REMOVEFROM they
/// cause in updating contexts (REMOVEFROM ahead of EXPUNGE, ADDTO after
/// EXISTS, as RFC 5267 §4.3.3-4 require).
pub(crate) async fn sync_selected_mailbox(
    reader: &mut ImapReader,
    mail_root: &str,
    selected: &mut Option<SelectedMailbox>,
    contexts: &mut commands::context::UpdateContexts,
    options: mailbox::SyncOptions,
) -> Result<()> {
    let Some(current) = selected.as_ref() else {
        return Ok(());
    };
    if mailbox::is_current(mail_root, current).await? {
        // Nothing to report, except for messages a context could not read
        // before.
        let output = contexts.refresh(Some(current), options.imap4rev2).await?;
        if !output.is_empty() {
            write(reader, output.as_bytes()).await?;
        }
        return Ok(());
    }
    let (refreshed, events) =
        mailbox::refresh_selected_mailbox(mail_root, current, options).await?;
    let mut output = contexts.before_events(current, &events);
    for event in &events {
        output.push_str(&event.response_line(options));
    }
    *selected = Some(refreshed);
    output.push_str(
        &contexts
            .refresh(selected.as_ref(), options.imap4rev2)
            .await?,
    );
    if !output.is_empty() {
        write(reader, output.as_bytes()).await?;
    }
    Ok(())
}

async fn sync_account_storage_quota(
    mail_root: &str,
    address: &str,
    db_path: Option<&str>,
) -> Result<()> {
    let Some(db_path) = db_path else {
        return Ok(());
    };
    let (local, domain) = mailbox::address_parts(address)?;
    let db_path = db_path.to_string();
    let address = address.to_string();
    let mail_root = mail_root.to_string();
    tokio::task::spawn_blocking(move || {
        let mailbox = rmail_common::db::get_mailbox(&db_path, &address)?
            .ok_or_else(|| anyhow!("authenticated mailbox no longer exists"))?;
        rmail_common::imap_state::set_storage_quota(
            Path::new(&mail_root),
            &domain,
            &local,
            mailbox.quota_bytes,
        )
    })
    .await??;
    Ok(())
}

#[cfg(test)]
mod progress_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test(start_paused = true)]
    async fn long_commands_report_progress_until_they_finish() {
        let (server, mut client) = tokio::io::duplex(4096);
        let mut reader = ImapReader::new(Box::new(crate::transport::SwitchableStream::new(
            Box::new(server),
        )));
        let output = with_progress(&mut reader, "A1", async {
            tokio::time::sleep(std::time::Duration::from_secs(25)).await;
            7
        })
        .await
        .unwrap();
        assert_eq!(output, 7);
        let finished = with_progress(&mut reader, "x]y", async { 8 })
            .await
            .unwrap();
        assert_eq!(finished, 8);
        drop(reader);
        let mut sent = String::new();
        client.read_to_string(&mut sent).await.unwrap();
        // Two ticks in 25 seconds; a command that finishes at once sends none.
        assert_eq!(
            sent,
            "* OK [INPROGRESS (\"A1\" NIL NIL)] Still working\r\n".repeat(2)
        );
    }
}
