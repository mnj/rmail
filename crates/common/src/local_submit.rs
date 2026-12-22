//! Sending through this server's own submission service, so mail from
//! webmail, JMAP and released scheduled messages gets exactly the checks,
//! routing, signing and limits of any other authenticated client. The
//! caller authenticates over loopback with the local submission secret as
//! the user it acts for (SASL `X-RMAIL-WEBMAIL`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(120);

/// The loopback address to reach a submission listener: wildcard listeners
/// map to loopback; specific non-loopback addresses cannot be used, since
/// the server only accepts webmail's credential from loopback.
pub fn local_submission_address(listeners: &[String]) -> Option<SocketAddr> {
    listeners.iter().find_map(|listener| {
        let address: SocketAddr = listener.parse().ok()?;
        let ip = match address.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip if ip.is_loopback() => ip,
            _ => return None,
        };
        Some(SocketAddr::new(ip, address.port()))
    })
}

/// A refusal from the submission service, with its reply text, which is
/// meant for the user (such as a refused recipient or a rate limit).
#[derive(Debug)]
pub struct Refused {
    reason: String,
    /// The reply code, when the message as a whole was refused.
    code: Option<u16>,
    /// The recipients refused, when it was for them: all of them, or with
    /// [`submit_as`] at least one.
    pub recipients: Vec<RefusedRecipient>,
}

impl Refused {
    fn message(what: &str, code: u16, text: &str) -> Self {
        Self {
            reason: format!("{what}: {code} {text}"),
            code: Some(code),
            recipients: Vec::new(),
        }
    }

    /// The message was refused as a whole, but might be taken later.
    pub fn is_temporary(&self) -> bool {
        self.code.is_some_and(temporary)
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for Refused {}

/// A recipient the submission service refused, with its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedRecipient {
    pub address: String,
    pub code: u16,
    pub text: String,
}

impl RefusedRecipient {
    /// A full mailbox, say: trying again later may work.
    pub fn is_temporary(&self) -> bool {
        temporary(self.code)
    }
}

impl std::fmt::Display for RefusedRecipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({} {})", self.address, self.code, self.text)
    }
}

fn temporary(code: u16) -> bool {
    (400..500).contains(&code)
}

struct Client {
    stream: BufReader<TcpStream>,
}

impl Client {
    /// One reply, possibly multi-line: (code, text of the last line).
    async fn reply(&mut self) -> anyhow::Result<(u16, String)> {
        loop {
            let mut line = String::new();
            if self.stream.read_line(&mut line).await? == 0 {
                anyhow::bail!("submission service closed the connection");
            }
            if line.len() < 4 {
                anyhow::bail!("malformed reply from submission service: {line:?}");
            }
            let code: u16 = line[..3].parse()?;
            let text = line[4..].trim_end().to_string();
            if line.as_bytes()[3] != b'-' {
                return Ok((code, text));
            }
        }
    }

    async fn command(&mut self, line: &str) -> anyhow::Result<(u16, String)> {
        self.stream.get_mut().write_all(line.as_bytes()).await?;
        self.stream.get_mut().write_all(b"\r\n").await?;
        self.reply().await
    }

    async fn expect(&mut self, line: &str, code: u16, what: &str) -> anyhow::Result<()> {
        let (got, text) = self.command(line).await?;
        if got != code {
            return Err(Refused::message(what, got, &text).into());
        }
        Ok(())
    }
}

/// Submit `data` from `user` to `recipients`.
pub async fn submit(
    address: SocketAddr,
    mail_root: &Path,
    user: &str,
    recipients: &[String],
    data: &[u8],
) -> anyhow::Result<()> {
    submit_as(address, mail_root, user, user, recipients, data).await
}

/// Submit `data` as the signed-in `user` with envelope sender `mail_from`
/// (an alias of theirs, say); the submission service decides whether the
/// user may use it.
pub async fn submit_as(
    address: SocketAddr,
    mail_root: &Path,
    user: &str,
    mail_from: &str,
    recipients: &[String],
    data: &[u8],
) -> anyhow::Result<()> {
    exchange(address, mail_root, user, mail_from, recipients, data, false)
        .await
        .map(|_| ())
}

/// [`submit_as`] for messages nobody is waiting to correct: recipients the
/// service refuses are left out, and returned with its replies. Fails when
/// it refuses all of them.
pub async fn submit_to_accepted(
    address: SocketAddr,
    mail_root: &Path,
    user: &str,
    mail_from: &str,
    recipients: &[String],
    data: &[u8],
) -> anyhow::Result<Vec<RefusedRecipient>> {
    exchange(address, mail_root, user, mail_from, recipients, data, true).await
}

async fn exchange(
    address: SocketAddr,
    mail_root: &Path,
    user: &str,
    mail_from: &str,
    recipients: &[String],
    data: &[u8],
    leave_out_refused: bool,
) -> anyhow::Result<Vec<RefusedRecipient>> {
    // Addresses go into SMTP commands; a line break would start another.
    // Bad recipients are refused one by one below.
    if !envelope_address(mail_from) {
        return Err(Refused::message(
            "sender refused",
            553,
            &format!("invalid address {mail_from:?}"),
        )
        .into());
    }
    let key = {
        let mail_root = mail_root.to_path_buf();
        tokio::task::spawn_blocking(move || crate::runtime::webmail_submission_key(&mail_root))
            .await??
    };
    let exchange = async {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
            .await
            .map_err(|_| anyhow::anyhow!("submission service at {address} did not answer"))??;
        let mut client = Client {
            stream: BufReader::new(stream),
        };
        let (code, text) = client.reply().await?;
        if code != 220 {
            anyhow::bail!("submission service greeting: {code} {text}");
        }
        client
            .expect("EHLO webmail.localhost", 250, "greeting")
            .await?;
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}\0{key}"));
        let (code, text) = client
            .command(&format!("AUTH X-RMAIL-WEBMAIL {token}"))
            .await?;
        if code != 235 {
            anyhow::bail!("submission service refused webmail's credential: {code} {text}");
        }
        let utf8 = !mail_from.is_ascii() || recipients.iter().any(|r| !r.is_ascii());
        client
            .expect(
                &format!(
                    "MAIL FROM:<{mail_from}>{}",
                    if utf8 { " SMTPUTF8" } else { "" }
                ),
                250,
                "sender refused",
            )
            .await?;
        let mut refused = Vec::new();
        for recipient in recipients {
            let (code, text) = if envelope_address(recipient) {
                client.command(&format!("RCPT TO:<{recipient}>")).await?
            } else {
                (553, "5.1.3 invalid address".to_string())
            };
            if code != 250 && code != 251 {
                refused.push(RefusedRecipient {
                    address: recipient.clone(),
                    code,
                    text,
                });
            }
        }
        if !refused.is_empty() && (!leave_out_refused || refused.len() == recipients.len()) {
            let _ = client.command("RSET").await;
            let list: Vec<String> = refused.iter().map(ToString::to_string).collect();
            return Err(Refused {
                reason: format!("recipients refused: {}", list.join(", ")),
                code: None,
                recipients: refused,
            }
            .into());
        }
        let (code, text) = client.command("DATA").await?;
        if code != 354 {
            return Err(Refused::message("message refused", code, &text).into());
        }
        let mut body = Vec::with_capacity(data.len() + 64);
        for line in data.split_inclusive(|&b| b == b'\n') {
            if line.first() == Some(&b'.') {
                body.push(b'.');
            }
            body.extend_from_slice(line);
        }
        if !body.ends_with(b"\r\n") {
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b".\r\n");
        client.stream.get_mut().write_all(&body).await?;
        let (code, text) = client.reply().await?;
        if code != 250 {
            return Err(Refused::message("message refused", code, &text).into());
        }
        let _ = client.command("QUIT").await;
        Ok(refused)
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("submission service timed out"))?
}

/// An address that can stand between `<` and `>` in MAIL or RCPT.
fn envelope_address(address: &str) -> bool {
    !address.is_empty()
        && address.len() <= 320
        && address.contains('@')
        && !address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '<' || c == '>')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_map_to_loopback_and_remote_addresses_are_skipped() {
        let pick = |list: &[&str]| {
            local_submission_address(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            pick(&["0.0.0.0:587"]),
            Some("127.0.0.1:587".parse().unwrap())
        );
        assert_eq!(pick(&["[::]:587"]), Some("[::1]:587".parse().unwrap()));
        assert_eq!(
            pick(&["192.0.2.5:587", "127.0.0.1:2587"]),
            Some("127.0.0.1:2587".parse().unwrap())
        );
        assert_eq!(pick(&["192.0.2.5:587"]), None);
        assert_eq!(pick(&[]), None);
    }

    /// A submission service that knows no `nobody@example.test`.
    async fn service() -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut commands = Vec::new();
            stream.get_mut().write_all(b"220 test\r\n").await.unwrap();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return commands;
                }
                let reply: &[u8] = match line.split([' ', '\r']).next().unwrap() {
                    "AUTH" => b"235 ok\r\n",
                    "DATA" => {
                        stream.get_mut().write_all(b"354 go\r\n").await.unwrap();
                        let mut content = String::new();
                        while content != ".\r\n" {
                            content.clear();
                            stream.read_line(&mut content).await.unwrap();
                        }
                        b"250 sent\r\n"
                    }
                    "RCPT" if line.contains("nobody@") => b"550 5.1.1 No such user\r\n",
                    _ => b"250 ok\r\n",
                };
                commands.push(line.trim_end().to_string());
                stream.get_mut().write_all(reply).await.unwrap();
            }
        });
        (address, task)
    }

    #[tokio::test]
    async fn a_refused_recipient_stops_the_message_or_is_left_out() {
        let td = tempfile::tempdir().unwrap();
        let to = ["a@example.test", "nobody@example.test"].map(String::from);
        let me = "me@example.test";
        let data = b"Subject: x\r\n\r\nx\r\n";

        let (address, commands) = service().await;
        let error = submit_as(address, td.path(), me, me, &to, data)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("nobody@example.test"), "{error}");
        assert!(!commands.await.unwrap().contains(&"DATA".to_string()));

        let (address, commands) = service().await;
        let refused = submit_to_accepted(address, td.path(), me, me, &to, data)
            .await
            .unwrap();
        assert_eq!(refused.len(), 1);
        assert_eq!(
            refused[0].to_string(),
            "nobody@example.test (550 5.1.1 No such user)"
        );
        assert!(!refused[0].is_temporary());
        assert!(commands.await.unwrap().contains(&"DATA".to_string()));

        let (address, commands) = service().await;
        let refused = submit_to_accepted(address, td.path(), me, me, &to[1..], data).await;
        assert!(refused.unwrap_err().downcast_ref::<Refused>().is_some());
        assert!(!commands.await.unwrap().contains(&"DATA".to_string()));
    }

    #[test]
    fn envelope_addresses_cannot_carry_commands() {
        assert!(envelope_address("a@example.test"));
        assert!(!envelope_address("a@example.test>\r\nRCPT TO:<b@x.test"));
        assert!(!envelope_address("a b@example.test"));
        assert!(!envelope_address(""));
    }
}
