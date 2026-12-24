//! ManageSieve (RFC 5804): lets mail clients upload and activate the Sieve
//! scripts that `rmail_smtpd` runs at delivery. Served by the IMAP daemon so
//! it shares its TLS certificate, hot reload, shutdown and connection limits.
//!
//! Authentication is SASL PLAIN, offered only over TLS (or from loopback).

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rmail_common::access::Access;
use rmail_common::auth::{PasswordAuthResult, authenticate_password};
use rmail_common::runtime::GracefulShutdown;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

use crate::RawStream;
use crate::input::trailing_literal_marker;
use crate::listener::accept_connection_from;
use crate::tls::TlsContext;

const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_SCRIPT_BYTES: usize = 1 << 20;
const MAX_SCRIPTS: usize = 20;
const MAX_NAME_CHARS: usize = 128;
const MAX_ARGS: usize = 8;
const UNAUTHENTICATED_TIMEOUT: Duration = Duration::from_secs(2 * 60);
const AUTHENTICATED_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

type Stream = BufReader<Box<dyn RawStream + Send>>;

#[derive(Clone)]
pub(crate) struct ManageSieveContext {
    pub db_path: String,
    pub tls: watch::Receiver<Option<Arc<TlsContext>>>,
    pub session_limit: Arc<Semaphore>,
    pub connection_rate_limit: usize,
    pub shutdown: GracefulShutdown,
}

pub(crate) async fn run_listener(
    addr: String,
    listener: TcpListener,
    ctx: ManageSieveContext,
) -> Result<()> {
    imap_log!("info", "managesieve_listener_started", { "address": addr });
    let mut clients = rmail_common::proxy::ClientAcceptor::new(listener, "imapd", addr.clone());
    let mut shutdown_signal = ctx.shutdown.subscribe();
    loop {
        if *shutdown_signal.borrow() {
            return Ok(());
        }
        let (mut stream, peer) = tokio::select! {
            changed = shutdown_signal.changed() => {
                changed.context("waiting for ManageSieve shutdown signal")?;
                return Ok(());
            }
            accepted = clients.accept() => accepted,
        };
        if !accept_connection_from(peer.ip(), ctx.connection_rate_limit) {
            let _ = stream
                .write_all(b"BYE \"Connection rate limit exceeded\"\r\n")
                .await;
            continue;
        }
        let Ok(permit) = ctx.session_limit.clone().try_acquire_owned() else {
            let _ = stream
                .write_all(b"BYE \"Too many concurrent sessions\"\r\n")
                .await;
            continue;
        };
        let session = ctx.shutdown.start_session();
        let tls = ctx.tls.borrow().clone();
        let db_path = ctx.db_path.clone();
        tokio::spawn(async move {
            let _session = session;
            let _permit = permit;
            if let Err(error) = serve(Box::new(stream), Some(peer), tls, db_path).await {
                imap_log!("error", "managesieve_session_failed", { "peer": peer.to_string(), "error": error.to_string() });
            }
        });
    }
}

const NON_SYNC_ONLY: &str = "literals must be non-synchronizing {n+}";

#[derive(Debug)]
enum ProtoError {
    /// Malformed command; the session continues.
    Syntax(&'static str),
    /// It cannot be told where the next command begins; the session ends.
    Lost(&'static str),
    /// A literal or line over the limits; the session ends.
    TooLarge,
    Closed,
    Io(std::io::Error),
}

impl From<std::io::Error> for ProtoError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// One command argument: a string (quoted or literal) or a bare number/atom.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Str(Vec<u8>),
    Atom(String),
}

impl Arg {
    fn text(&self) -> Option<String> {
        match self {
            Self::Str(bytes) => String::from_utf8(bytes.clone()).ok(),
            Self::Atom(atom) => Some(atom.clone()),
        }
    }
}

async fn read_line(reader: &mut Stream) -> Result<Vec<u8>, ProtoError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(ProtoError::Closed);
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(index) => {
                line.extend_from_slice(&available[..index]);
                reader.consume(index + 1);
                break;
            }
            None => {
                let len = available.len();
                line.extend_from_slice(available);
                reader.consume(len);
            }
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(ProtoError::TooLarge);
        }
    }
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtoError::TooLarge);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

/// Tokens of one line segment, plus the size of a trailing `{n+}` literal.
fn tokenize(line: &[u8]) -> Result<(Vec<Arg>, Option<usize>), ProtoError> {
    let mut args = Vec::new();
    let mut i = 0;
    while i < line.len() {
        match line[i] {
            b' ' | b'\t' => i += 1,
            b'"' => {
                let mut out = Vec::new();
                i += 1;
                loop {
                    match line.get(i) {
                        None => return Err(ProtoError::Syntax("unterminated string")),
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(b'\\') => match line.get(i + 1) {
                            Some(&c @ (b'"' | b'\\')) => {
                                out.push(c);
                                i += 2;
                            }
                            _ => return Err(ProtoError::Syntax("invalid escape")),
                        },
                        Some(&c) => {
                            out.push(c);
                            i += 1;
                        }
                    }
                }
                args.push(Arg::Str(out));
            }
            b'{' => {
                let rest = &line[i + 1..];
                let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                let tail = &rest[digits..];
                if digits == 0 || tail != b"+}" {
                    return Err(ProtoError::Syntax(NON_SYNC_ONLY));
                }
                let size: usize = std::str::from_utf8(&rest[..digits])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or(ProtoError::TooLarge)?;
                return Ok((args, Some(size)));
            }
            _ => {
                let start = i;
                while i < line.len() && !matches!(line[i], b' ' | b'\t' | b'"' | b'{') {
                    i += 1;
                }
                args.push(Arg::Atom(
                    String::from_utf8_lossy(&line[start..i]).into_owned(),
                ));
            }
        }
        if args.len() > MAX_ARGS {
            return Err(ProtoError::Syntax("too many arguments"));
        }
    }
    Ok((args, None))
}

/// All tokens of the next command, reading any literals it carries. Those of
/// a malformed one come as well, and are read before it is refused: they are
/// data, not commands.
async fn read_tokens(reader: &mut Stream) -> Result<Vec<Arg>, ProtoError> {
    let mut all = Vec::new();
    let mut malformed = None;
    let mut budget = MAX_SCRIPT_BYTES + 2 * MAX_LINE_BYTES;
    loop {
        let line = read_line(reader).await?;
        match tokenize(&line) {
            Ok((mut args, _)) if malformed.is_none() => all.append(&mut args),
            Ok(_) => {}
            Err(ProtoError::Syntax(message)) => malformed = malformed.or(Some(message)),
            Err(error) => return Err(error),
        }
        let Some(literal) = trailing_literal_marker(&line) else {
            return match malformed {
                Some(message) => Err(ProtoError::Syntax(message)),
                None => Ok(all),
            };
        };
        if !literal.non_sync {
            // Nothing invites the client to send it, so it may come or not.
            return Err(ProtoError::Lost(NON_SYNC_ONLY));
        }
        budget = budget
            .checked_sub(line.len())
            .and_then(|left| left.checked_sub(literal.size))
            .ok_or(ProtoError::TooLarge)?;
        let mut data = vec![0u8; literal.size];
        reader.read_exact(&mut data).await?;
        if malformed.is_some() {
            continue;
        }
        all.push(Arg::Str(data));
        if all.len() > MAX_ARGS {
            malformed = Some("too many arguments");
        }
    }
}

fn quote(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("\"{}\"", clean.replace('\\', "\\\\").replace('"', "\\\""))
}

fn valid_script_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && !name.chars().any(|c| c.is_control())
}

struct Session {
    reader: Stream,
    peer: Option<SocketAddr>,
    tls: Option<Arc<TlsContext>>,
    encrypted: bool,
    db_path: String,
    user: Option<String>,
    /// What the user signed in with; the session ends with it.
    access: Option<Access>,
}

enum Flow {
    Continue,
    Close,
}

pub(crate) async fn serve(
    stream: Box<dyn RawStream + Send>,
    peer: Option<SocketAddr>,
    tls: Option<Arc<TlsContext>>,
    db_path: String,
) -> Result<()> {
    let mut session = Session {
        reader: BufReader::new(stream),
        peer,
        tls,
        encrypted: false,
        db_path,
        user: None,
        access: None,
    };
    if session.run().await? {
        rmail_common::net::close(&mut session.reader).await;
    }
    Ok(())
}

impl Session {
    /// Returns whether the client may still be sending something.
    async fn run(&mut self) -> Result<bool> {
        self.send_capabilities("rMail ManageSieve ready").await?;
        loop {
            let idle = if self.user.is_some() {
                AUTHENTICATED_TIMEOUT
            } else {
                UNAUTHENTICATED_TIMEOUT
            };
            let tokens = match timeout(idle, read_tokens(&mut self.reader)).await {
                Err(_) => {
                    self.send("BYE \"Idle timeout\"\r\n").await?;
                    return Ok(true);
                }
                Ok(Ok(tokens)) => tokens,
                Ok(Err(ProtoError::Syntax(message))) => {
                    self.send(&format!("NO {}\r\n", quote(message))).await?;
                    continue;
                }
                Ok(Err(ProtoError::Lost(message))) => {
                    self.send(&format!("BYE {}\r\n", quote(message))).await?;
                    return Ok(true);
                }
                Ok(Err(ProtoError::TooLarge)) => {
                    self.send("BYE (QUOTA/MAXSIZE) \"Command too large\"\r\n")
                        .await?;
                    return Ok(true);
                }
                Ok(Err(ProtoError::Closed)) => return Ok(true),
                Ok(Err(ProtoError::Io(error))) => return Err(error.into()),
            };
            let Some(first) = tokens.first() else {
                self.send("NO \"Empty command\"\r\n").await?;
                continue;
            };
            if let Some(access) = &mut self.access
                && access.ended(Path::new(&self.db_path)).await
            {
                self.send("BYE \"Signed out: the account or its password has changed\"\r\n")
                    .await?;
                return Ok(true);
            }
            let name = first.text().unwrap_or_default().to_ascii_uppercase();
            let args = &tokens[1..];
            match self.dispatch(&name, args).await? {
                Flow::Continue => {}
                Flow::Close => return Ok(name != "LOGOUT"),
            }
        }
    }

    async fn send(&mut self, text: &str) -> Result<()> {
        self.reader.get_mut().write_all(text.as_bytes()).await?;
        self.reader.get_mut().flush().await?;
        Ok(())
    }

    fn plaintext_auth_allowed(&self) -> bool {
        self.encrypted || self.peer.is_some_and(|peer| peer.ip().is_loopback())
    }

    async fn send_capabilities(&mut self, ok_text: &str) -> Result<()> {
        let mut text = String::from("\"IMPLEMENTATION\" \"rMail\"\r\n");
        text.push_str(&format!(
            "\"SIEVE\" {}\r\n",
            quote(&rmail_sieve::SUPPORTED_EXTENSIONS.join(" "))
        ));
        text.push_str(&format!(
            "\"SASL\" {}\r\n",
            quote(if self.plaintext_auth_allowed() {
                "PLAIN"
            } else {
                ""
            })
        ));
        if !self.encrypted && self.tls.is_some() {
            text.push_str("\"STARTTLS\"\r\n");
        }
        text.push_str("\"VERSION\" \"1.0\"\r\n");
        if let Some(user) = &self.user {
            text.push_str(&format!("\"OWNER\" {}\r\n", quote(user)));
        }
        text.push_str(&format!("OK {}\r\n", quote(ok_text)));
        self.send(&text).await
    }

    /// Send `text` and keep the session open.
    async fn reply(&mut self, text: &str) -> Result<Flow> {
        self.send(text).await?;
        Ok(Flow::Continue)
    }

    async fn dispatch(&mut self, name: &str, args: &[Arg]) -> Result<Flow> {
        match name {
            "CAPABILITY" => {
                self.send_capabilities("Capability completed").await?;
            }
            "NOOP" => {
                let reply = match args.first().and_then(Arg::text) {
                    Some(tag) => format!("OK (TAG {}) \"Done\"\r\n", quote(&tag)),
                    None => "OK \"Done\"\r\n".to_string(),
                };
                self.send(&reply).await?;
            }
            "LOGOUT" => {
                self.send("OK \"Logout completed\"\r\n").await?;
                return Ok(Flow::Close);
            }
            "STARTTLS" => self.starttls().await?,
            "AUTHENTICATE" => return self.authenticate(args).await,
            "UNAUTHENTICATE" => {
                self.access = None;
                if self.user.take().is_some() {
                    self.send("OK \"Unauthenticated\"\r\n").await?;
                } else {
                    self.send("NO \"Not authenticated\"\r\n").await?;
                }
            }
            "HAVESPACE" | "PUTSCRIPT" | "LISTSCRIPTS" | "SETACTIVE" | "GETSCRIPT"
            | "DELETESCRIPT" | "RENAMESCRIPT" | "CHECKSCRIPT" => {
                let Some(user) = self.user.clone() else {
                    self.send("NO \"Authenticate first\"\r\n").await?;
                    return Ok(Flow::Continue);
                };
                let reply = script_command(&self.db_path, &user, name, args).await;
                self.send(&reply).await?;
            }
            _ => self.send("NO \"Unknown command\"\r\n").await?,
        }
        Ok(Flow::Continue)
    }

    async fn starttls(&mut self) -> Result<()> {
        if self.encrypted {
            return self.send("NO \"TLS is already active\"\r\n").await;
        }
        let Some(tls) = self.tls.clone() else {
            return self.send("NO \"TLS is not available\"\r\n").await;
        };
        self.send("OK \"Begin TLS negotiation now\"\r\n").await?;
        // Nothing buffered may be carried across the handshake.
        let (placeholder, _) = tokio::io::duplex(1);
        let plain =
            std::mem::replace(&mut self.reader, BufReader::new(Box::new(placeholder))).into_inner();
        match timeout(TLS_HANDSHAKE_TIMEOUT, tls.acceptor.accept(plain)).await {
            Ok(Ok(stream)) => {
                self.reader = BufReader::new(Box::new(stream));
                self.encrypted = true;
                self.send_capabilities("TLS negotiation completed").await
            }
            Ok(Err(error)) => Err(error).context("ManageSieve TLS handshake failed"),
            Err(_) => anyhow::bail!("ManageSieve TLS handshake timed out"),
        }
    }

    async fn authenticate(&mut self, args: &[Arg]) -> Result<Flow> {
        if self.user.is_some() {
            return self.reply("NO \"Already authenticated\"\r\n").await;
        }
        let Some(mechanism) = args.first().and_then(Arg::text) else {
            return self
                .reply("NO \"AUTHENTICATE needs a mechanism\"\r\n")
                .await;
        };
        if !mechanism.eq_ignore_ascii_case("PLAIN") {
            return self
                .reply("NO \"Unsupported authentication mechanism\"\r\n")
                .await;
        }
        if !self.plaintext_auth_allowed() {
            return self
                .reply("NO (ENCRYPT-NEEDED) \"Start TLS before authenticating\"\r\n")
                .await;
        }
        let ip: Option<IpAddr> = self.peer.map(|peer| peer.ip());
        if let Some(remaining) = ip.and_then(crate::auth::auth_block_remaining) {
            return self
                .reply(&format!(
                    "NO \"Too many failed attempts; try again in {} seconds\"\r\n",
                    remaining.as_secs().max(1)
                ))
                .await;
        }
        let initial = match args.get(1) {
            Some(arg) => arg.clone(),
            None => {
                self.send("\"\"\r\n").await?;
                // Same idle limit as an unauthenticated command, so a silent
                // client cannot hold a session slot.
                match timeout(UNAUTHENTICATED_TIMEOUT, read_tokens(&mut self.reader)).await {
                    Ok(Ok(mut tokens)) if tokens.len() == 1 => tokens.remove(0),
                    Ok(Ok(_)) | Ok(Err(ProtoError::Syntax(_))) => {
                        return self
                            .reply("NO \"Invalid authentication response\"\r\n")
                            .await;
                    }
                    Err(_) => {
                        self.send("BYE \"Idle timeout\"\r\n").await?;
                        return Ok(Flow::Close);
                    }
                    // Unread literal bytes would otherwise be parsed as commands.
                    Ok(Err(ProtoError::Lost(message))) => {
                        self.send(&format!("BYE {}\r\n", quote(message))).await?;
                        return Ok(Flow::Close);
                    }
                    Ok(Err(ProtoError::TooLarge)) => {
                        self.send("BYE (QUOTA/MAXSIZE) \"Command too large\"\r\n")
                            .await?;
                        return Ok(Flow::Close);
                    }
                    Ok(Err(ProtoError::Closed)) => return Ok(Flow::Close),
                    Ok(Err(ProtoError::Io(error))) => return Err(error.into()),
                }
            }
        };
        let Some(encoded) = initial.text() else {
            return self
                .reply("NO \"Invalid authentication response\"\r\n")
                .await;
        };
        if encoded == "*" {
            return self.reply("NO \"Authentication cancelled\"\r\n").await;
        }
        let decoded = if encoded.is_empty() || encoded == "=" {
            Vec::new()
        } else {
            match BASE64.decode(encoded.trim()) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return self
                        .reply("NO \"Invalid base64 in authentication\"\r\n")
                        .await;
                }
            }
        };
        let mut parts = decoded.split(|&b| b == 0);
        let (authzid, authcid, password) =
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(z), Some(c), Some(p), None) => (
                    String::from_utf8_lossy(z).into_owned(),
                    String::from_utf8_lossy(c).into_owned(),
                    String::from_utf8_lossy(p).into_owned(),
                ),
                _ => return self.reply("NO \"Malformed PLAIN response\"\r\n").await,
            };
        match authenticate_password(Some(&self.db_path), &authcid, &password).await {
            PasswordAuthResult::Success(mailbox) => {
                let address = mailbox.address.to_ascii_lowercase();
                if !authzid.is_empty()
                    && !authzid.eq_ignore_ascii_case(&authcid)
                    && !authzid.eq_ignore_ascii_case(&address)
                {
                    return self
                        .reply("NO \"Authorization identity not permitted\"\r\n")
                        .await;
                }
                if let Some(ip) = ip {
                    crate::auth::reset_auth_failures(ip);
                }
                self.user = Some(address);
                self.access = Some(Access::to(&mailbox));
                self.reply("OK \"Authentication successful\"\r\n").await
            }
            PasswordAuthResult::Rejected => {
                if let Some(ip) = ip {
                    crate::auth::record_auth_failure(ip);
                }
                self.reply("NO \"Authentication failed\"\r\n").await
            }
            PasswordAuthResult::Unavailable { .. } => {
                self.reply("NO \"Authentication temporarily unavailable\"\r\n")
                    .await
            }
        }
    }
}

/// Run one of the script commands for `user`; returns the full reply.
async fn script_command(db_path: &str, user: &str, name: &str, args: &[Arg]) -> String {
    {
        let db = db_path.to_string();
        let account = user.to_string();
        let text = |index: usize| args.get(index).and_then(Arg::text);
        match name {
            "LISTSCRIPTS" => match listing(&db, &account).await {
                Ok(list) => {
                    let mut out = String::new();
                    for (script, active) in list {
                        out.push_str(&quote(&script));
                        out.push_str(if active { " ACTIVE\r\n" } else { "\r\n" });
                    }
                    out.push_str("OK \"Listscripts completed\"\r\n");
                    out
                }
                Err(error) => error,
            },
            "GETSCRIPT" => {
                let Some(script) = text(0) else {
                    return "NO \"GETSCRIPT needs a script name\"\r\n".to_string();
                };
                let result =
                    run_db(move || rmail_common::db::get_sieve_script(&db, &account, &script))
                        .await;
                match result {
                    Ok(Some(content)) => format!(
                        "{{{}}}\r\n{}\r\nOK \"Getscript completed\"\r\n",
                        content.len(),
                        content
                    ),
                    Ok(None) => {
                        "NO (NONEXISTENT) \"There is no script by that name\"\r\n".to_string()
                    }
                    Err(error) => error,
                }
            }
            "CHECKSCRIPT" => match text(0) {
                Some(source) => match rmail_sieve::Script::parse(&source) {
                    Ok(_) => "OK \"Script is valid\"\r\n".to_string(),
                    Err(error) => format!("NO {}\r\n", quote(&error.to_string())),
                },
                None => "NO \"CHECKSCRIPT needs a script\"\r\n".to_string(),
            },
            "HAVESPACE" => {
                let (Some(script), Some(size)) =
                    (text(0), text(1).and_then(|s| s.parse::<usize>().ok()))
                else {
                    return "NO \"HAVESPACE needs a name and a size\"\r\n".to_string();
                };
                if !valid_script_name(&script) {
                    return "NO \"Invalid script name\"\r\n".to_string();
                }
                if size > MAX_SCRIPT_BYTES {
                    return "NO (QUOTA/MAXSIZE) \"Script is too large\"\r\n".to_string();
                }
                match listing(&db, &account).await {
                    Ok(list)
                        if list.len() >= MAX_SCRIPTS
                            && !list.iter().any(|(name, _)| *name == script) =>
                    {
                        "NO (QUOTA/MAXSCRIPTS) \"Too many scripts\"\r\n".to_string()
                    }
                    Ok(_) => "OK \"Space available\"\r\n".to_string(),
                    Err(error) => error,
                }
            }
            "PUTSCRIPT" => {
                let (Some(script), Some(source)) = (text(0), args.get(1).and_then(Arg::text))
                else {
                    return "NO \"PUTSCRIPT needs a name and a script\"\r\n".to_string();
                };
                if !valid_script_name(&script) {
                    return "NO \"Invalid script name\"\r\n".to_string();
                }
                if source.len() > MAX_SCRIPT_BYTES {
                    return "NO (QUOTA/MAXSIZE) \"Script is too large\"\r\n".to_string();
                }
                if let Err(error) = rmail_sieve::Script::parse(&source) {
                    return format!("NO {}\r\n", quote(&error.to_string()));
                }
                match listing(&db, &account).await {
                    Ok(list)
                        if list.len() >= MAX_SCRIPTS
                            && !list.iter().any(|(name, _)| *name == script) =>
                    {
                        return "NO (QUOTA/MAXSCRIPTS) \"Too many scripts\"\r\n".to_string();
                    }
                    Ok(_) => {}
                    Err(error) => return error,
                }
                match run_db(move || {
                    rmail_common::db::put_sieve_script(&db, &account, &script, &source)
                })
                .await
                {
                    Ok(()) => "OK \"Putscript completed\"\r\n".to_string(),
                    Err(error) => error,
                }
            }
            "SETACTIVE" => {
                let Some(script) = text(0) else {
                    return "NO \"SETACTIVE needs a script name\"\r\n".to_string();
                };
                let target = (!script.is_empty()).then_some(script);
                match run_db(move || {
                    rmail_common::db::set_active_sieve_script(&db, &account, target.as_deref())
                })
                .await
                {
                    Ok(true) => "OK \"Setactive completed\"\r\n".to_string(),
                    Ok(false) => {
                        "NO (NONEXISTENT) \"There is no script by that name\"\r\n".to_string()
                    }
                    Err(error) => error,
                }
            }
            "DELETESCRIPT" => {
                let Some(script) = text(0) else {
                    return "NO \"DELETESCRIPT needs a script name\"\r\n".to_string();
                };
                let list = match listing(&db, &account).await {
                    Ok(list) => list,
                    Err(error) => return error,
                };
                match list.iter().find(|(name, _)| *name == script) {
                    None => "NO (NONEXISTENT) \"There is no script by that name\"\r\n".to_string(),
                    Some((_, true)) => {
                        "NO (ACTIVE) \"Cannot delete the active script\"\r\n".to_string()
                    }
                    Some(_) => match run_db(move || {
                        rmail_common::db::delete_sieve_script(&db, &account, &script)
                    })
                    .await
                    {
                        Ok(_) => "OK \"Deletescript completed\"\r\n".to_string(),
                        Err(error) => error,
                    },
                }
            }
            "RENAMESCRIPT" => {
                let (Some(from), Some(to)) = (text(0), text(1)) else {
                    return "NO \"RENAMESCRIPT needs two names\"\r\n".to_string();
                };
                if !valid_script_name(&to) {
                    return "NO \"Invalid script name\"\r\n".to_string();
                }
                let list = match listing(&db, &account).await {
                    Ok(list) => list,
                    Err(error) => return error,
                };
                if !list.iter().any(|(name, _)| *name == from) {
                    return "NO (NONEXISTENT) \"There is no script by that name\"\r\n".to_string();
                }
                if list.iter().any(|(name, _)| *name == to) {
                    return "NO (ALREADYEXISTS) \"A script with that name already exists\"\r\n"
                        .to_string();
                }
                match run_db(move || {
                    rmail_common::db::rename_sieve_script(&db, &account, &from, &to)
                })
                .await
                {
                    Ok(_) => "OK \"Renamescript completed\"\r\n".to_string(),
                    Err(error) => error,
                }
            }
            _ => "NO \"Unknown command\"\r\n".to_string(),
        }
    }
}

/// The result of `work`, or the reply that it failed.
async fn run_db<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let result = tokio::task::spawn_blocking(work).await;
    result.map_err(Into::into).flatten().map_err(|error| {
        // RFC 5804 section 1.3: the same command works a little later.
        let code = match rmail_common::sqlite_pool::is_busy(&error) {
            true => "(TRYLATER) ",
            false => "",
        };
        format!(
            "NO {code}{}\r\n",
            quote(&format!("Database error: {error}"))
        )
    })
}

async fn listing(db: &str, account: &str) -> Result<Vec<(String, bool)>, String> {
    let (db, account) = (db.to_string(), account.to_string());
    run_db(move || rmail_common::db::list_sieve_scripts(&db, &account)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn setup() -> (tempfile::TempDir, String) {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("rmail.db");
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "user@example.test", Some("plain:password"), None, None)
            .unwrap();
        (td, db.display().to_string())
    }

    async fn run_with(db: &str, peer: &str, input: &str) -> String {
        let (mut client, server) = duplex(1 << 22);
        let task = tokio::spawn(serve(
            Box::new(server),
            Some(peer.parse().unwrap()),
            None,
            db.to_string(),
        ));
        client.write_all(input.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap().unwrap();
        String::from_utf8(out).unwrap()
    }

    fn plain(user: &str, password: &str) -> String {
        BASE64.encode(format!("\0{user}\0{password}"))
    }

    fn login() -> String {
        format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"\r\n",
            plain("user@example.test", "password")
        )
    }

    const LOOPBACK: &str = "127.0.0.1:4000";

    #[test]
    fn tokenizer_handles_quotes_atoms_and_literals() {
        let (args, literal) = tokenize(br#"PUTSCRIPT "a \"b\" \\ c" 42"#).unwrap();
        assert_eq!(
            args,
            vec![
                Arg::Atom("PUTSCRIPT".into()),
                Arg::Str(b"a \"b\" \\ c".to_vec()),
                Arg::Atom("42".into()),
            ]
        );
        assert_eq!(literal, None);
        let (args, literal) = tokenize(b"PUTSCRIPT \"n\" {12+}").unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(literal, Some(12));
        assert!(
            tokenize(b"X {12}").is_err(),
            "synchronizing literals are refused"
        );
        assert!(tokenize(b"X {+}").is_err());
        assert!(tokenize(b"X \"open").is_err());
        assert!(tokenize(br#"X "bad \n escape""#).is_err());
        assert!(tokenize(b"a b c d e f g h i j").is_err(), "argument cap");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_busy_database_is_something_to_try_again_later() {
        let (_td, db) = setup();
        let put = "PUTSCRIPT \"a\" {5+}\r\nkeep;\r\n";
        let out = run_with(&db, LOOPBACK, &format!("{}{put}", login())).await;
        assert!(out.contains("OK \"Putscript completed\""), "{out}");
        let other = rusqlite::Connection::open(&db).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let commands = format!("{}SETACTIVE \"a\"\r\n", login());
        let out = run_with(&db, LOOPBACK, &commands).await;
        assert!(out.contains("NO (TRYLATER) "), "{out}");
        assert!(!out.contains("NONEXISTENT"), "{out}");
        drop(other);
        let out = run_with(&db, LOOPBACK, &commands).await;
        assert!(out.contains("OK \"Setactive completed\""), "{out}");
    }

    #[test]
    fn quoting_neutralizes_control_characters() {
        assert_eq!(quote("a\"b\\c\r\nd"), "\"a\\\"b\\\\c  d\"");
        assert!(valid_script_name("vacation"));
        assert!(!valid_script_name(""));
        assert!(!valid_script_name("a\nb"));
        assert!(!valid_script_name(&"x".repeat(129)));
    }

    #[tokio::test]
    async fn greeting_advertises_capabilities() {
        let (_td, db) = setup();
        let out = run_with(&db, LOOPBACK, "LOGOUT\r\n").await;
        assert!(out.starts_with("\"IMPLEMENTATION\" \"rMail\"\r\n"), "{out}");
        assert!(
            out.contains("\"SIEVE\" \"fileinto envelope imap4flags copy body relational vacation"),
            "{out}"
        );
        assert!(out.contains("\"SASL\" \"PLAIN\"\r\n"), "{out}");
        assert!(out.contains("\"VERSION\" \"1.0\"\r\n"), "{out}");
        assert!(!out.contains("STARTTLS"), "no TLS configured: {out}");
        assert!(out.contains("OK \"rMail ManageSieve ready\"\r\n"), "{out}");
        assert!(out.ends_with("OK \"Logout completed\"\r\n"), "{out}");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_authenticate_continuation_times_out() {
        let (_td, db) = setup();
        let (mut client, server) = duplex(1 << 16);
        let task = tokio::spawn(serve(
            Box::new(server),
            Some(LOOPBACK.parse().unwrap()),
            None,
            db,
        ));
        client
            .write_all(b"AUTHENTICATE \"PLAIN\"\r\n")
            .await
            .unwrap();
        // The client stays silent; paused time advances to the idle limit.
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap().unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.ends_with("\"\"\r\nBYE \"Idle timeout\"\r\n"), "{out}");
    }

    #[tokio::test]
    async fn oversized_authenticate_continuation_closes_the_session() {
        let (_td, db) = setup();
        let out = run_with(
            &db,
            LOOPBACK,
            "AUTHENTICATE \"PLAIN\"\r\n{99999999+}\r\nLOGOUT\r\n",
        )
        .await;
        assert!(
            out.ends_with("BYE (QUOTA/MAXSIZE) \"Command too large\"\r\n"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn plain_login_needs_tls_unless_loopback() {
        let (_td, db) = setup();
        let out = run_with(&db, "203.0.113.5:4000", &format!("{}LOGOUT\r\n", login())).await;
        assert!(out.contains("\"SASL\" \"\"\r\n"), "{out}");
        assert!(out.contains("NO (ENCRYPT-NEEDED)"), "{out}");
        let out = run_with(&db, "203.0.113.5:4000", "STARTTLS\r\nLOGOUT\r\n").await;
        assert!(out.contains("NO \"TLS is not available\""), "{out}");
    }

    #[tokio::test]
    async fn authentication_succeeds_fails_and_gates_commands() {
        let (_td, db) = setup();
        let out = run_with(&db, LOOPBACK, "LISTSCRIPTS\r\nLOGOUT\r\n").await;
        assert!(out.contains("NO \"Authenticate first\""), "{out}");

        let bad = format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"\r\nLISTSCRIPTS\r\nLOGOUT\r\n",
            plain("user@example.test", "wrong")
        );
        let out = run_with(&db, LOOPBACK, &bad).await;
        assert!(out.contains("NO \"Authentication failed\""), "{out}");
        assert!(out.contains("NO \"Authenticate first\""), "{out}");

        // Without an initial response the server prompts with an empty string.
        let prompted = format!(
            "AUTHENTICATE \"PLAIN\"\r\n\"{}\"\r\nLISTSCRIPTS\r\nLOGOUT\r\n",
            plain("user@example.test", "password")
        );
        let out = run_with(&db, LOOPBACK, &prompted).await;
        assert!(
            out.contains("\"\"\r\nOK \"Authentication successful\""),
            "{out}"
        );
        assert!(out.contains("OK \"Listscripts completed\""), "{out}");

        let out = run_with(
            &db,
            LOOPBACK,
            "AUTHENTICATE \"SCRAM-SHA-256\"\r\nAUTHENTICATE \"PLAIN\" \"*\"\r\nBOGUS\r\nLOGOUT\r\n",
        )
        .await;
        assert!(
            out.contains("NO \"Unsupported authentication mechanism\""),
            "{out}"
        );
        assert!(out.contains("NO \"Authentication cancelled\""), "{out}");
        assert!(out.contains("NO \"Unknown command\""), "{out}");
        // Authorization identity must be the user.
        let authz = BASE64.encode("someone@else.test\0user@example.test\0password");
        let out = run_with(
            &db,
            LOOPBACK,
            &format!("AUTHENTICATE \"PLAIN\" \"{authz}\"\r\nLOGOUT\r\n"),
        )
        .await;
        assert!(
            out.contains("NO \"Authorization identity not permitted\""),
            "{out}"
        );
    }

    #[tokio::test]
    async fn script_lifecycle() {
        let (_td, db) = setup();
        let script = "require \"fileinto\";\r\nfileinto \"Work\";\r\n";
        let session = format!(
            "{login}\
             PUTSCRIPT \"work\" \"keep;\"\r\n\
             PUTSCRIPT \"lit\" {{{len}+}}\r\n{script}\r\n\
             LISTSCRIPTS\r\n\
             SETACTIVE \"lit\"\r\n\
             LISTSCRIPTS\r\n\
             GETSCRIPT \"lit\"\r\n\
             DELETESCRIPT \"lit\"\r\n\
             DELETESCRIPT \"work\"\r\n\
             DELETESCRIPT \"work\"\r\n\
             RENAMESCRIPT \"lit\" \"main\"\r\n\
             RENAMESCRIPT \"nope\" \"x\"\r\n\
             RENAMESCRIPT \"main\" \"main\"\r\n\
             SETACTIVE \"\"\r\n\
             SETACTIVE \"ghost\"\r\n\
             DELETESCRIPT \"main\"\r\n\
             LISTSCRIPTS\r\n\
             LOGOUT\r\n",
            login = login(),
            len = script.len(),
        );
        let out = run_with(&db, LOOPBACK, &session).await;
        let expected = [
            "OK \"Authentication successful\"\r\n",
            "OK \"Putscript completed\"\r\n",
            "OK \"Putscript completed\"\r\n",
            "\"lit\"\r\n\"work\"\r\nOK \"Listscripts completed\"\r\n",
            "OK \"Setactive completed\"\r\n",
            "\"lit\" ACTIVE\r\n\"work\"\r\nOK \"Listscripts completed\"\r\n",
            &format!(
                "{{{}}}\r\n{script}\r\nOK \"Getscript completed\"\r\n",
                script.len()
            ),
            "NO (ACTIVE) \"Cannot delete the active script\"\r\n",
            "OK \"Deletescript completed\"\r\n",
            "NO (NONEXISTENT) \"There is no script by that name\"\r\n",
            "OK \"Renamescript completed\"\r\n",
            "NO (NONEXISTENT) \"There is no script by that name\"\r\n",
            "NO (ALREADYEXISTS) \"A script with that name already exists\"\r\n",
            "OK \"Setactive completed\"\r\n",
            "NO (NONEXISTENT) \"There is no script by that name\"\r\n",
            "OK \"Deletescript completed\"\r\n",
            "OK \"Listscripts completed\"\r\n",
            "OK \"Logout completed\"\r\n",
        ];
        let mut rest = out
            .split_once("OK \"rMail ManageSieve ready\"\r\n")
            .unwrap()
            .1;
        for chunk in expected {
            rest = rest
                .strip_prefix(chunk)
                .unwrap_or_else(|| panic!("expected {chunk:?} next, got {rest:?}"));
        }
        assert!(rest.is_empty(), "{rest:?}");
    }

    #[tokio::test]
    async fn active_script_is_what_delivery_reads() {
        let (_td, db) = setup();
        let session = format!(
            "{}PUTSCRIPT \"s\" \"discard;\"\r\nSETACTIVE \"s\"\r\nLOGOUT\r\n",
            login()
        );
        run_with(&db, LOOPBACK, &session).await;
        assert_eq!(
            rmail_common::db::get_active_sieve_script(&db, "user@example.test")
                .unwrap()
                .as_deref(),
            Some("discard;")
        );
    }

    #[tokio::test]
    async fn invalid_scripts_are_rejected_with_a_line_number() {
        let (_td, db) = setup();
        // A literal carries real newlines (`\n` in a quoted string is just `n`).
        let src = "keep;\r\nbogus;\r\n";
        let session = format!(
            "{}CHECKSCRIPT \"keep;\"\r\nCHECKSCRIPT {{{}+}}\r\n{src}\r\nPUTSCRIPT \"bad\" \"fileinto \\\"x\\\";\"\r\nPUTSCRIPT \"\" \"keep;\"\r\nLISTSCRIPTS\r\nLOGOUT\r\n",
            login(),
            src.len()
        );
        let out = run_with(&db, LOOPBACK, &session).await;
        assert!(out.contains("OK \"Script is valid\""), "{out}");
        assert!(
            out.contains("NO \"line 2: unknown command `bogus`\""),
            "{out}"
        );
        assert!(
            out.contains("NO \"line 1: \\\"fileinto\\\" requires `require \\\"fileinto\\\";`\""),
            "{out}"
        );
        assert!(out.contains("NO \"Invalid script name\""), "{out}");
        // Nothing was stored.
        assert!(
            out.contains("OK \"Listscripts completed\"\r\nOK \"Logout"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn a_session_ends_with_its_account() {
        let (td, db) = setup();
        let path = td.path().join("rmail.db");
        let (client, server) = duplex(1 << 16);
        let task = tokio::spawn(serve(
            Box::new(server),
            Some(LOOPBACK.parse().unwrap()),
            None,
            db,
        ));
        let mut client = tokio::io::BufReader::new(client);
        let script = "PUTSCRIPT \"fwd\" {33+}\r\nredirect \"elsewhere@other.test\";\n";
        client
            .get_mut()
            .write_all(format!("{}{script}\r\nNOOP \"stored\"\r\n", login()).as_bytes())
            .await
            .unwrap();
        read_until(&mut client, "OK (TAG").await;
        rmail_common::accounts::remove(&path, &td.path().join("mail"), "user@example.test")
            .unwrap();
        let add = |password| {
            rmail_common::db::add_mailbox(&path, "user@example.test", Some(password), None, None)
        };
        add("plain:other").unwrap();
        client
            .get_mut()
            .write_all(format!("{script}\r\nSETACTIVE \"fwd\"\r\n").as_bytes())
            .await
            .unwrap();
        let mut rest = String::new();
        timeout(Duration::from_secs(10), client.read_to_string(&mut rest))
            .await
            .expect("closed in time")
            .unwrap();
        assert!(rest.contains("BYE"), "{rest}");
        assert!(!rest.contains("OK \""), "{rest}");
        task.await.unwrap().unwrap();
        let scripts = rmail_common::db::list_sieve_scripts(&path, "user@example.test").unwrap();
        assert!(scripts.is_empty(), "{scripts:?}");
    }

    #[tokio::test]
    async fn script_count_and_size_are_limited() {
        let (_td, db) = setup();
        let mut session = login();
        for i in 0..MAX_SCRIPTS + 1 {
            session.push_str(&format!("PUTSCRIPT \"s{i}\" \"keep;\"\r\n"));
        }
        // Replacing an existing name is still allowed at the limit.
        session.push_str("PUTSCRIPT \"s0\" \"discard;\"\r\nHAVESPACE \"new\" 10\r\nHAVESPACE \"s0\" 10\r\nHAVESPACE \"s0\" 99999999\r\nLOGOUT\r\n");
        let out = run_with(&db, LOOPBACK, &session).await;
        assert_eq!(
            out.matches("OK \"Putscript completed\"").count(),
            MAX_SCRIPTS + 1,
            "{out}"
        );
        assert_eq!(out.matches("NO (QUOTA/MAXSCRIPTS)").count(), 2, "{out}");
        assert!(out.contains("OK \"Space available\""), "{out}");
        assert!(out.contains("NO (QUOTA/MAXSIZE)"), "{out}");
    }

    #[tokio::test]
    async fn oversized_literals_close_the_session() {
        let (_td, db) = setup();
        let session = format!(
            "{}PUTSCRIPT \"big\" {{{}+}}\r\nLISTSCRIPTS\r\n",
            login(),
            MAX_SCRIPT_BYTES * 2
        );
        let out = run_with(&db, LOOPBACK, &session).await;
        assert!(out.contains("BYE (QUOTA/MAXSIZE)"), "{out}");
        assert!(!out.contains("Listscripts completed"), "{out}");
    }

    #[tokio::test]
    async fn malformed_lines_do_not_end_the_session() {
        let (_td, db) = setup();
        let out = run_with(
            &db,
            LOOPBACK,
            "NOOP \"abc\r\nNOOP \"t1\"\r\nNOOP\r\nLOGOUT\r\n",
        )
        .await;
        assert!(out.contains("NO \"unterminated string\""), "{out}");
        assert!(out.contains("OK (TAG \"t1\") \"Done\""), "{out}");
        assert!(out.contains("OK \"Done\""), "{out}");
    }

    #[tokio::test]
    async fn literals_of_malformed_commands_are_not_commands() {
        let (_td, db) = setup();
        let data = "NOOP \"smuggled\"\r\n";
        let literal = format!("{{{}+}}\r\n{data}", data.len());
        for command in [
            format!("PUTSCRIPT \"a\\b\" {literal}"),
            format!("PUTSCRIPT \"abc {literal}"),
            format!("PUTSCRIPT {{x}} {literal}"),
            format!("PUTSCRIPT {literal} \"abc {literal}"),
            format!("PUTSCRIPT{} {literal}", " x".repeat(MAX_ARGS + 1)),
            format!("PUTSCRIPT{}", format!(" {literal}").repeat(MAX_ARGS + 3)),
            format!("NOSUCH {literal}"),
            format!("AUTHENTICATE \"NOSUCH\" {literal}"),
            format!("AUTHENTICATE \"PLAIN\"\r\n\"abc {literal}"),
        ] {
            let session = format!("{command}\r\nNOOP \"next\"\r\nLOGOUT\r\n");
            let out = run_with(&db, LOOPBACK, &session).await;
            assert!(!out.contains("smuggled"), "{command}: {out}");
            assert!(out.contains("NO \""), "{command}: {out}");
            assert!(out.contains("OK (TAG \"next\")"), "{command}: {out}");
        }
        // Whether the data of this one comes cannot be known, and that of
        // these is too much to read.
        for command in [
            format!("NOOP {{{}}}\r\n{data}", data.len()),
            format!("NOOP \"abc {{{}+}}\r\n{data}", MAX_SCRIPT_BYTES * 2),
            format!("NOOP {{99999999999999999999999+}}\r\n{data}"),
        ] {
            let out = run_with(&db, LOOPBACK, &format!("{command}\r\n")).await;
            assert!(out.contains("BYE "), "{command}: {out}");
            assert!(!out.contains("smuggled"), "{command}: {out}");
        }
    }

    #[tokio::test]
    async fn the_last_answer_arrives() {
        let (_td, db) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(serve(Box::new(server), None, None, db));
        let mut data = b"PUTSCRIPT \"a\" {99999999+}\r\n".to_vec();
        data.resize(200_000, b'x');
        for _ in 0..2 {
            client.write_all(&data).await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let mut answers = String::new();
        client.read_to_string(&mut answers).await.unwrap();
        assert!(answers.contains("\r\nBYE "), "{answers}");
        drop(client);
        task.await.unwrap().unwrap();
    }

    async fn read_until(reader: &mut (impl AsyncBufReadExt + Unpin), marker: &str) -> String {
        let mut out = String::new();
        loop {
            let mut line = String::new();
            let read = timeout(Duration::from_secs(10), reader.read_line(&mut line))
                .await
                .expect("server reply in time")
                .unwrap();
            assert!(read > 0, "connection closed before {marker:?}: {out}");
            out.push_str(&line);
            if line.starts_with(marker) {
                return out;
            }
        }
    }

    #[tokio::test]
    async fn starttls_upgrades_then_allows_plain_login() {
        let (_td, db) = setup();
        let (cert, key) = rmail_common::test_support::localhost_cert();
        let tls = crate::tls::load_tls_context(cert, key).unwrap();
        let (client, server) = duplex(1 << 20);
        let task = tokio::spawn(serve(
            Box::new(server),
            Some("203.0.113.9:5000".parse().unwrap()),
            Some(tls),
            db.clone(),
        ));

        let mut plain = BufReader::new(client);
        let greeting = read_until(&mut plain, "OK ").await;
        assert!(greeting.contains("\"STARTTLS\"\r\n"), "{greeting}");
        assert!(greeting.contains("\"SASL\" \"\"\r\n"), "{greeting}");
        // Plain-text login is refused before TLS.
        plain.get_mut().write_all(login().as_bytes()).await.unwrap();
        assert!(
            read_until(&mut plain, "NO ")
                .await
                .contains("(ENCRYPT-NEEDED)")
        );
        plain.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
        assert!(
            read_until(&mut plain, "OK ")
                .await
                .contains("Begin TLS negotiation now")
        );

        let config = rmail_common::test_support::tls_client_config(&[]);
        let tls_stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                plain.into_inner(),
            )
            .await
            .expect("TLS handshake");
        let mut secure = BufReader::new(tls_stream);
        // The server re-sends its capabilities once TLS is up.
        let caps = read_until(&mut secure, "OK ").await;
        assert!(caps.contains("\"SASL\" \"PLAIN\"\r\n"), "{caps}");
        assert!(!caps.contains("STARTTLS"), "{caps}");
        assert!(caps.contains("TLS negotiation completed"), "{caps}");

        secure
            .get_mut()
            .write_all(
                format!(
                    "{}PUTSCRIPT \"s\" \"keep;\"\r\nSTARTTLS\r\nLOGOUT\r\n",
                    login()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let rest = read_until(&mut secure, "OK \"Logout").await;
        assert!(rest.contains("OK \"Authentication successful\""), "{rest}");
        assert!(rest.contains("OK \"Putscript completed\""), "{rest}");
        assert!(rest.contains("NO \"TLS is already active\""), "{rest}");
        task.await.unwrap().unwrap();
        assert_eq!(
            rmail_common::db::list_sieve_scripts(&db, "user@example.test").unwrap(),
            vec![("s".to_string(), false)]
        );
    }
}
