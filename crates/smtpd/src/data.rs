//! Reading message content (DATA and BDAT) and building trace headers.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::time::{Instant, timeout_at};

use crate::memory::Reservation;
use crate::{DATA_READ_TIMEOUT, SmtpService, server_hostname};

pub(crate) enum DataReadResult {
    Complete(Vec<u8>),
    TooLarge,
    /// The memory for messages being received is used up (`crate::memory`).
    NoMemory,
    LineTooLong,
    InvalidLineEnding,
    /// A "." line that is not a strict `<CRLF>.<CRLF>` (bare LF or CR before
    /// or after the dot). Other implementations may treat it as the end of
    /// data, so the rest of the stream cannot be trusted (SMTP smuggling).
    AmbiguousTerminator,
    Timeout,
    Eof,
}

/// What a message may look like.
#[derive(Clone, Copy)]
pub(crate) struct ContentLimits {
    pub message_bytes: usize,
    /// Longest line, CRLF included; `None` accepts any that fits the message.
    pub line_bytes: Option<usize>,
}

/// What is known of the DATA line being read. The line itself is not kept
/// apart: it may be as long as the message.
#[derive(Default)]
struct LineState {
    len: usize,
    /// CRs seen, and whether the last byte was one.
    crs: usize,
    ends_with_cr: bool,
    /// Bytes other than CR, and whether the first of them is a dot.
    others: usize,
    dot: bool,
}

impl LineState {
    /// Take in the next bytes of the line, its LF excluded.
    fn read(&mut self, bytes: &[u8]) {
        let crs = bytes.iter().filter(|byte| **byte == b'\r').count();
        if self.others == 0 {
            self.dot = bytes.iter().find(|byte| **byte != b'\r') == Some(&b'.');
        }
        self.crs += crs;
        self.others += bytes.len() - crs;
        self.len += bytes.len();
        if let Some(last) = bytes.last() {
            self.ends_with_cr = *last == b'\r';
        }
    }

    /// The line ends with CRLF and contains no other CR.
    fn strictly_terminated(&self) -> bool {
        self.ends_with_cr && self.crs == 1
    }

    /// Nothing but a dot, whatever CRs surround it.
    fn lone_dot(&self) -> bool {
        self.dot && self.others == 1
    }
}

/// How long a client may take to send a message. A connection may stall, but
/// only for so long in all: what arrives buys more time, at a rate the
/// slowest honest line keeps up with, and never more than one stall. So a
/// client that stops, or sends a byte now and then, does not hold on to the
/// memory and the session its message takes.
#[derive(Clone, Copy)]
pub(crate) struct Pace {
    deadline: Instant,
}

/// 16 kbit/s.
const MIN_BYTES_PER_SECOND: usize = 2 * 1024;

impl Pace {
    pub(crate) fn start() -> Self {
        Self {
            deadline: Instant::now() + DATA_READ_TIMEOUT,
        }
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    fn received(&mut self, bytes: usize) {
        let earned = Duration::from_secs_f64(bytes as f64 / MIN_BYTES_PER_SECOND as f64);
        self.deadline = (self.deadline + earned).min(Instant::now() + DATA_READ_TIMEOUT);
    }
}

/// Read DATA content up to `<CRLF>.<CRLF>` (RFC 5321 section 4.1.1.4).
///
/// Only a "." line that ends with CRLF and follows a CRLF-terminated line
/// (or the DATA command itself) ends the message. Lines with a bare LF or
/// bare CR mark the message as failed while the content is drained to the
/// real terminator. A "." line terminated or preceded by a bare LF/CR is an
/// ambiguous end-of-data sequence that another server may have honoured, so
/// the caller must reply and close the connection instead of interpreting
/// the following bytes as commands.
///
/// Once the message has failed nothing more of it is kept, so neither an
/// oversized message nor an endless line costs memory.
pub(crate) async fn read_smtp_data<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    limits: ContentLimits,
    memory: &mut Reservation,
) -> Result<DataReadResult> {
    let mut data: Vec<u8> = Vec::new();
    let mut failure: Option<DataReadResult> = None;
    // The DATA command line itself ended with CRLF.
    let mut previous_strict = true;
    let mut line = LineState::default();
    let mut line_start = 0;
    let mut pace = Pace::start();
    loop {
        let available = match timeout_at(pace.deadline(), reader.fill_buf()).await {
            Ok(available) => available?,
            Err(_) => return Ok(DataReadResult::Timeout),
        };
        if available.is_empty() {
            return Ok(DataReadResult::Eof);
        }
        let end = available.iter().position(|byte| *byte == b'\n');
        let taken = end.map_or(available.len(), |end| end + 1);
        line.read(&available[..end.unwrap_or(taken)]);
        if failure.is_none() {
            if limits
                .line_bytes
                .is_some_and(|limit| line.len + usize::from(end.is_some()) > limit)
                // Not the terminator, however it is mangled.
                && !line.lone_dot()
            {
                failure = Some(DataReadResult::LineTooLong);
            } else if !memory.extend(&mut data, &available[..taken]) {
                failure = Some(DataReadResult::NoMemory);
            } else if data.len() > limits.message_bytes + b".\r\n".len() {
                failure = Some(DataReadResult::TooLarge);
            }
        }
        reader.consume(taken);
        pace.received(taken);
        if end.is_some() {
            let strict = line.strictly_terminated();
            if line.lone_dot() {
                if strict && previous_strict {
                    data.truncate(line_start);
                    return Ok(failure.unwrap_or(DataReadResult::Complete(data)));
                }
                return Ok(DataReadResult::AmbiguousTerminator);
            }
            if failure.is_none() {
                if !strict {
                    failure = Some(DataReadResult::InvalidLineEnding);
                } else {
                    if data[line_start..].starts_with(b"..") {
                        data.remove(line_start);
                    }
                    if data.len() > limits.message_bytes {
                        failure = Some(DataReadResult::TooLarge);
                    }
                }
            }
            previous_strict = strict;
            line = LineState::default();
            line_start = data.len();
        }
        if failure.is_some() {
            data = Vec::new();
            memory.release();
            line_start = 0;
        }
    }
}

/// How a BDAT chunk came in.
pub(crate) enum ChunkRead {
    /// Appended to the message.
    Kept,
    /// Read past, because the memory for messages is used up.
    NoMemory,
    Timeout,
}

/// Read a chunk of `size` bytes onto the end of `data`. The buffer grows as
/// the bytes arrive: a client only has to announce a size, not send it.
pub(crate) async fn read_chunk<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    size: usize,
    data: &mut Vec<u8>,
    memory: &mut Reservation,
    pace: &mut Pace,
) -> Result<ChunkRead> {
    let mut remaining = size;
    let mut kept = true;
    while remaining != 0 {
        let available = match timeout_at(pace.deadline(), reader.fill_buf()).await {
            Ok(available) => available?,
            Err(_) => return Ok(ChunkRead::Timeout),
        };
        if available.is_empty() {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        let take = remaining.min(available.len());
        if kept && !memory.extend(data, &available[..take]) {
            kept = false;
            *data = Vec::new();
            memory.release();
        }
        reader.consume(take);
        pace.received(take);
        remaining -= take;
    }
    Ok(if kept {
        ChunkRead::Kept
    } else {
        ChunkRead::NoMemory
    })
}

/// Read past a refused chunk. False when the client stopped sending.
pub(crate) async fn discard_chunk<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    size: usize,
) -> Result<bool> {
    let mut pace = Pace::start();
    let mut remaining = size;
    let mut scratch = [0; 8192];
    while remaining != 0 {
        let take = remaining.min(scratch.len());
        let read = match timeout_at(pace.deadline(), reader.read(&mut scratch[..take])).await {
            Ok(read) => read?,
            Err(_) => return Ok(false),
        };
        if read == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        pace.received(read);
        remaining -= read;
    }
    Ok(true)
}

/// Content of a BDAT message that is not BINARYMIME: lines ending with CRLF,
/// no other CR or LF, no NUL, and no line over `line_bytes`.
pub(crate) fn valid_text_message_form(data: &[u8], line_bytes: Option<usize>) -> bool {
    let longest = line_bytes.map_or(usize::MAX, |limit| limit.saturating_sub(2));
    let mut line_len = 0usize;
    let mut index = 0usize;
    while index < data.len() {
        match data[index] {
            b'\r' if data.get(index + 1) == Some(&b'\n') => {
                if line_len > longest {
                    return false;
                }
                line_len = 0;
                index += 2;
            }
            b'\r' | b'\n' | 0 => return false,
            _ => {
                line_len += 1;
                index += 1;
            }
        }
    }
    line_len <= longest
}

pub(crate) fn received_header(
    peer: Option<SocketAddr>,
    helo_name: Option<&str>,
    service: SmtpService,
    extended_smtp: bool,
    encrypted: bool,
    authenticated: bool,
    priority: Option<i8>,
) -> Vec<u8> {
    let helo = helo_name.unwrap_or("unknown");
    let protocol = if service == SmtpService::Lmtp {
        "LMTP"
    } else if encrypted && authenticated {
        "ESMTPSA"
    } else if encrypted {
        "ESMTPS"
    } else if authenticated {
        "ESMTPA"
    } else if extended_smtp {
        "ESMTP"
    } else {
        "SMTP"
    };
    let timestamp = chrono_like_utc_timestamp();
    // RFC 5321 section 4.4: "by" names the receiving host.
    let host = server_hostname();
    // RFC 6710 section 6: the PRIORITY clause records the priority this
    // server assigned.
    let priority = priority
        .map(|priority| format!(" PRIORITY {priority}"))
        .unwrap_or_default();
    match peer {
        Some(peer) => format!(
            "Received: from {helo} ([{}]) by {host} (rMail) with {protocol}{priority}; {timestamp}\r\n",
            peer.ip()
        ),
        None => format!(
            "Received: from {helo} by {host} (rMail) with {protocol}{priority}; {timestamp}\r\n"
        ),
    }
    .into_bytes()
}

fn chrono_like_utc_timestamp() -> String {
    chrono::Utc::now().to_rfc2822()
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    const LIMITS: ContentLimits = ContentLimits {
        message_bytes: 64 * 1024,
        line_bytes: None,
    };

    async fn read(input: &[u8], limits: ContentLimits) -> (DataReadResult, Vec<u8>) {
        // A small buffer, so lines arrive in pieces.
        let mut reader = BufReader::with_capacity(7, input);
        let result = read_smtp_data(&mut reader, limits, &mut Reservation::of(1 << 20))
            .await
            .unwrap();
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        (result, rest)
    }

    #[tokio::test]
    async fn content_is_unstuffed_and_ends_at_the_terminator() {
        let (result, rest) = read(b"a\r\n..b\r\n...\r\n.c\r\n\r\n.\r\nQUIT\r\n", LIMITS).await;
        assert!(
            matches!(result, DataReadResult::Complete(data) if data == b"a\r\n.b\r\n..\r\n.c\r\n\r\n")
        );
        assert_eq!(rest, b"QUIT\r\n");
        let (result, _) = read(b".\r\n", LIMITS).await;
        assert!(matches!(result, DataReadResult::Complete(data) if data.is_empty()));
    }

    #[tokio::test]
    async fn long_lines_do_not_weaken_the_smuggling_checks() {
        let long = "x".repeat(5000);
        for limits in [
            LIMITS,
            ContentLimits {
                line_bytes: Some(1000),
                ..LIMITS
            },
        ] {
            for end in [
                "\n.\r\n",
                "\r\n.\n",
                "\r\n.\r\r\n",
                "\r.\n",
                "\n.\n",
                "\r\n\r.\r\n",
            ] {
                let input = format!("{long}{end}MAIL FROM:<x@y>\r\n.\r\n");
                let (result, _) = read(input.as_bytes(), limits).await;
                let strict = matches!(result, DataReadResult::AmbiguousTerminator)
                    // "x\r.\n" is one line with a bare CR, not a lone dot.
                    || (end == "\r.\n" && !matches!(result, DataReadResult::Complete(_)));
                assert!(strict, "{end:?}");
            }
            for bare in ["\n", "\r", "\r\r\n"] {
                let input = format!("{long}{bare}{long}\r\nend\r\n.\r\nQUIT\r\n");
                let (result, rest) = read(input.as_bytes(), limits).await;
                let refused = if limits.line_bytes.is_none() {
                    matches!(result, DataReadResult::InvalidLineEnding)
                } else {
                    matches!(result, DataReadResult::LineTooLong)
                };
                assert!(refused, "{bare:?}");
                assert_eq!(rest, b"QUIT\r\n");
            }
        }
        // A dot lost among thousands of CRs is still ambiguous.
        let input = format!("a\r\n.{}\nMAIL\r\n.\r\n", "\r".repeat(5000));
        let (result, _) = read(input.as_bytes(), LIMITS).await;
        assert!(matches!(result, DataReadResult::AmbiguousTerminator));
    }

    #[tokio::test]
    async fn an_endless_line_is_drained_without_being_kept() {
        let input = ["x".repeat(200 * 1024).as_bytes(), b"\r\n.\r\nQUIT\r\n"].concat();
        let (result, rest) = read(&input, LIMITS).await;
        assert!(matches!(result, DataReadResult::TooLarge));
        assert_eq!(rest, b"QUIT\r\n");
    }

    #[tokio::test]
    async fn a_message_of_exactly_the_limit_fits() {
        let body = ["x".repeat(LIMITS.message_bytes - 2).as_bytes(), b"\r\n"].concat();
        let (result, _) = read(&[&body[..], b".\r\n"].concat(), LIMITS).await;
        assert!(matches!(result, DataReadResult::Complete(data) if data == body));
        let (result, _) = read(&[b"x", &body[..], b".\r\n"].concat(), LIMITS).await;
        assert!(matches!(result, DataReadResult::TooLarge));
    }

    #[tokio::test]
    async fn without_memory_the_message_is_put_off_and_the_stream_stays_in_step() {
        let limits = ContentLimits {
            message_bytes: 1 << 20,
            line_bytes: None,
        };
        let input = ["x\r\n".repeat(200_000).as_bytes(), b".\r\nQUIT\r\n"].concat();
        let mut reader = BufReader::new(&input[..]);
        let result = read_smtp_data(&mut reader, limits, &mut Reservation::of(0))
            .await
            .unwrap();
        assert!(matches!(result, DataReadResult::NoMemory));

        let mut data = Vec::new();
        let mut reader = BufReader::new(&input[..]);
        let read = read_chunk(
            &mut reader,
            600_000,
            &mut data,
            &mut Reservation::of(0),
            &mut Pace::start(),
        )
        .await
        .unwrap();
        assert!(matches!(read, ChunkRead::NoMemory));
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b".\r\nQUIT\r\n");
    }

    /// Send `chunk` every `every` seconds and say how the reading ended, and
    /// after how long.
    async fn paced(chunk: &'static [u8], every: u64, chunks: usize) -> (DataReadResult, u64) {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            for _ in 0..chunks {
                tokio::time::sleep(Duration::from_secs(every)).await;
                if client.write_all(chunk).await.is_err() {
                    return;
                }
            }
            let _ = client.write_all(b".\r\n").await;
            // Keep the connection open.
            std::future::pending::<()>().await;
        });
        let limits = ContentLimits {
            message_bytes: 1 << 24,
            line_bytes: None,
        };
        let started = Instant::now();
        let mut reader = BufReader::new(server);
        let result = read_smtp_data(&mut reader, limits, &mut Reservation::of(1 << 26))
            .await
            .unwrap();
        writer.abort();
        (result, started.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stalls_is_let_go_and_a_slow_one_is_not() {
        // A line every four minutes used to keep the session forever.
        let (result, after) = paced(b"x\r\n", 240, 1000).await;
        assert!(matches!(result, DataReadResult::Timeout));
        assert_eq!(after, 300);
        // 6 MB at the slowest rate allowed, which takes most of an hour.
        let chunk: &'static [u8] = Box::leak([&[b'x'; 65_534][..], b"\r\n"].concat().into());
        let (result, after) = paced(chunk, 32, 100).await;
        assert!(matches!(result, DataReadResult::Complete(data) if data.len() == 6_553_600));
        assert_eq!(after, 3200);
        // Sending fast first does not buy a longer stall.
        let mut pace = Pace::start();
        pace.received(1 << 24);
        assert_eq!(pace.deadline(), Instant::now() + DATA_READ_TIMEOUT);
    }
}
