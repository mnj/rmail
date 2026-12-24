//! Reading what the client sends: bounded command lines, and the literals they
//! announce.
//!
//! The data of a non-synchronizing literal (RFC 7888) comes whatever the server
//! thinks of its command. So [`ImapReader`] keeps in mind what was announced and
//! how much of it was read, and [`ImapReader::settle`] drops the rest before the
//! next command. **Whoever refuses a command only has to answer**: what is on
//! its way is dropped there, and nowhere else.

use std::io::ErrorKind;
use std::ops::{Deref, DerefMut};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::{Instant, timeout_at};

use crate::MAX_LINE_BYTES;
use crate::transport::AsyncStream;

type Stream = BufReader<Box<dyn AsyncStream + Send + 'static>>;

pub(crate) enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// What the client still sends for a command, whether anybody wants it or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    /// Nothing: the next line is a command.
    Nothing,
    /// A literal of this size, once it was asked for.
    Invited(usize),
    /// So much of a literal, and the rest of its line.
    Literal(usize),
}

/// Whether the next command can be read after a refused one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settled {
    Clean,
    /// There is more to drop than the limit, or it takes too long: the
    /// connection has to end.
    TooLarge,
    TooSlow,
}

/// How long the client may pause in all while it sends what is dropped.
const MAX_DROP_TIME: Duration = Duration::from_secs(5 * 60);

/// What earns that time back, as when a message is received over SMTP: a large
/// message on a slow line may take longer, one byte now and then may not.
const MIN_BYTES_PER_SECOND: usize = 2 * 1024;

/// The client's side of a connection.
pub(crate) struct ImapReader {
    stream: Stream,
    expected: Expected,
    /// The line being read. It stays here when reading is cancelled.
    line: Vec<u8>,
    too_long: bool,
    /// How long to wait for the rest of a command.
    pub(crate) patience: Duration,
}

impl Deref for ImapReader {
    type Target = Stream;

    fn deref(&self) -> &Stream {
        &self.stream
    }
}

impl DerefMut for ImapReader {
    fn deref_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }
}

impl ImapReader {
    pub(crate) fn new(stream: Box<dyn AsyncStream + Send + 'static>) -> Self {
        Self {
            stream: BufReader::new(stream),
            expected: Expected::Nothing,
            line: Vec::new(),
            too_long: false,
            patience: MAX_DROP_TIME,
        }
    }

    pub(crate) fn into_stream(self) -> Box<dyn AsyncStream + Send + 'static> {
        self.stream.into_inner()
    }

    /// Have the client send the literal that the last line announced, if it
    /// waits to be asked.
    pub(crate) async fn invite_literal(&mut self) -> std::io::Result<()> {
        if let Expected::Invited(size) = self.expected {
            let stream = self.stream.get_mut();
            stream.write_all(b"+ Ready for literal data\r\n").await?;
            stream.flush().await?;
            self.expected = Expected::Literal(size);
        }
        Ok(())
    }

    /// Fill `buffer` from the literal that the last line announced.
    pub(crate) async fn read_literal(&mut self, buffer: &mut [u8]) -> std::io::Result<()> {
        let left = match self.expected {
            Expected::Literal(size) => size.checked_sub(buffer.len()),
            _ => None,
        };
        let Some(left) = left else {
            return Err(std::io::Error::other("no such literal was announced"));
        };
        tokio::time::timeout(self.patience, self.stream.read_exact(buffer)).await??;
        self.expected = Expected::Literal(left);
        Ok(())
    }

    /// Drop what still belongs to the last command, up to `limit` bytes in all.
    pub(crate) async fn settle(&mut self, limit: usize) -> std::io::Result<Settled> {
        match self.drop_literals(limit).await {
            Err(error) if error.kind() == ErrorKind::TimedOut => Ok(Settled::TooSlow),
            dropped => dropped,
        }
    }

    async fn drop_literals(&mut self, mut limit: usize) -> std::io::Result<Settled> {
        let mut deadline = Instant::now() + MAX_DROP_TIME;
        while let Expected::Literal(size) = self.expected {
            if size > limit || limit == 0 {
                return Ok(Settled::TooLarge);
            }
            let mut left = size;
            while left != 0 {
                let available = timeout_at(deadline, self.stream.fill_buf()).await??.len();
                let dropped = available.min(left);
                if dropped == 0 {
                    break;
                }
                self.stream.consume(dropped);
                left -= dropped;
                let earned = dropped as f64 / MIN_BYTES_PER_SECOND as f64;
                deadline = (deadline + Duration::from_secs_f64(earned))
                    .min(Instant::now() + MAX_DROP_TIME);
            }
            // The rest of the line can announce another one.
            let line = timeout_at(deadline, read_bounded_line(self, MAX_LINE_BYTES)).await??;
            let line = match line {
                BoundedLine::Line(line) => line.len(),
                BoundedLine::TooLong => MAX_LINE_BYTES,
                BoundedLine::Eof => 0,
            };
            limit = (limit - size).saturating_sub(line);
        }
        // One that waits to be asked for never comes.
        self.expected = Expected::Nothing;
        Ok(Settled::Clean)
    }
}

/// Read a line. This may be cancelled and called again.
pub(crate) async fn read_bounded_line(
    reader: &mut ImapReader,
    limit: usize,
) -> std::io::Result<BoundedLine> {
    // Of a line that is too long, only its end matters.
    const END: usize = 32;
    let ImapReader {
        stream,
        expected,
        line,
        too_long,
        ..
    } = reader;
    loop {
        let available = stream.fill_buf().await?;
        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |index| index + 1);
        line.extend_from_slice(&available[..consumed]);
        stream.consume(consumed);
        if *too_long || line.len() > limit {
            *too_long = true;
            line.drain(..line.len().saturating_sub(END));
        }
        if newline.is_none() && consumed != 0 {
            continue;
        }
        let line = std::mem::take(line);
        let too_long = std::mem::take(too_long);
        *expected = match trailing_literal_marker(&line) {
            Some(marker) if marker.non_sync => Expected::Literal(marker.size),
            Some(marker) => Expected::Invited(marker.size),
            // Digits that go on beyond the end that was kept.
            None if too_long && line.trim_ascii_end().ends_with(b"+}") => {
                Expected::Literal(usize::MAX)
            }
            None if closed_too_early(&line) => Expected::Literal(usize::MAX),
            None => Expected::Nothing,
        };
        return Ok(match (too_long, line.is_empty()) {
            (true, _) => BoundedLine::TooLong,
            (false, true) => BoundedLine::Eof,
            (false, false) => BoundedLine::Line(line),
        });
    }
}

/// Read a line in the middle of a command, for which a client that is still
/// there does not need long.
pub(crate) async fn read_next_line(
    reader: &mut ImapReader,
    limit: usize,
) -> std::io::Result<BoundedLine> {
    tokio::time::timeout(reader.patience, read_bounded_line(reader, limit)).await?
}

/// Whether the parenthesis that belongs after a literal's data comes before
/// it, as in `UTF8 (~{n+})`. Some clients send the data nevertheless, others
/// do not: nobody can tell where the next command begins.
fn closed_too_early(line: &[u8]) -> bool {
    let line = line.trim_ascii_end();
    let parens = line.iter().rev().take_while(|byte| **byte == b')').count();
    let literal = trailing_literal_marker(&line[..line.len() - parens]);
    parens != 0 && literal.is_some_and(|literal| literal.non_sync)
}

/// The announcement of a literal at the end of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrailingLiteralMarker {
    start: usize,
    /// `usize::MAX` for any number that is too large to be one.
    pub(crate) size: usize,
    pub(crate) non_sync: bool,
    literal8: bool,
}

pub(crate) fn trailing_literal_marker(line: &[u8]) -> Option<TrailingLiteralMarker> {
    // The command parsers do not mind blanks at the end of a line either.
    let line = line.trim_ascii_end().strip_suffix(b"}")?;
    let open = line.iter().rposition(|byte| *byte == b'{')?;
    let (digits, non_sync) = match line[open + 1..].strip_suffix(b"+") {
        Some(digits) => (digits, true),
        None => (&line[open + 1..], false),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let size = digits.iter().fold(0_usize, |size, digit| {
        size.saturating_mul(10)
            .saturating_add(usize::from(digit - b'0'))
    });
    let literal8 = line[..open].ends_with(b"~");
    Some(TrailingLiteralMarker {
        start: open - usize::from(literal8),
        size,
        non_sync,
        literal8,
    })
}

/// Why a command with literals in its line is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandLiteralError {
    TooLarge,
    Literal8,
    InvalidUtf8,
    Eof,
    Io,
}

/// Put the literals that `command` announces in its line, as quoted strings.
/// They may have `literal_limit` bytes together.
pub(crate) async fn read_textual_command_literals(
    reader: &mut ImapReader,
    mut command: Vec<u8>,
    line_limit: usize,
    literal_limit: usize,
) -> std::result::Result<Vec<u8>, CommandLiteralError> {
    let mut total_literal_bytes = 0usize;
    loop {
        let Some(marker) = trailing_literal_marker(&command) else {
            return Ok(command);
        };
        if marker.literal8 {
            return Err(CommandLiteralError::Literal8);
        }
        total_literal_bytes = total_literal_bytes.saturating_add(marker.size);
        if total_literal_bytes > literal_limit {
            return Err(CommandLiteralError::TooLarge);
        }
        reader
            .invite_literal()
            .await
            .map_err(|_| CommandLiteralError::Io)?;
        let mut literal = vec![0; marker.size];
        reader
            .read_literal(&mut literal)
            .await
            .map_err(|error| match error.kind() {
                ErrorKind::UnexpectedEof => CommandLiteralError::Eof,
                _ => CommandLiteralError::Io,
            })?;
        if std::str::from_utf8(&literal).is_err() {
            return Err(CommandLiteralError::InvalidUtf8);
        }
        command.truncate(marker.start);
        command.push(b'"');
        // CR and LF are escaped too, so a multi-line literal survives as one
        // quoted string instead of being rejected by the argument parser.
        for byte in literal {
            if matches!(byte, b'"' | b'\\' | b'\r' | b'\n') {
                command.push(b'\\');
            }
            command.push(byte);
        }
        command.push(b'"');
        let tail = match read_bounded_line(reader, line_limit)
            .await
            .map_err(|_| CommandLiteralError::Io)?
        {
            BoundedLine::Line(line) => line,
            BoundedLine::Eof => return Err(CommandLiteralError::Eof),
            BoundedLine::TooLong => return Err(CommandLiteralError::TooLarge),
        };
        command.extend_from_slice(&tail);
        if command.len() > line_limit.saturating_add(total_literal_bytes) {
            return Err(CommandLiteralError::TooLarge);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    fn connection() -> (DuplexStream, ImapReader) {
        let (client, server) = tokio::io::duplex(1 << 20);
        let stream = crate::transport::SwitchableStream::new(Box::new(server));
        (client, ImapReader::new(Box::new(stream)))
    }

    async fn line(reader: &mut ImapReader, limit: usize) -> Option<Vec<u8>> {
        match read_bounded_line(reader, limit).await.unwrap() {
            BoundedLine::Line(line) => Some(line),
            BoundedLine::TooLong | BoundedLine::Eof => None,
        }
    }

    #[test]
    fn announcements_are_found_at_the_end_of_a_line() {
        let found = |line: &str| {
            trailing_literal_marker(line.as_bytes())
                .map(|marker| (marker.start, marker.size, marker.non_sync, marker.literal8))
        };
        assert_eq!(found("A {3}\r\n"), Some((2, 3, false, false)));
        assert_eq!(found("A ~{3+}\r\n"), Some((2, 3, true, true)));
        assert_eq!(found("A (~{03+} \t\r\n"), Some((3, 3, true, true)));
        assert_eq!(
            found("{99999999999999999999999+}\n"),
            Some((0, usize::MAX, true, false))
        );
        for line in [
            "", "\r\n", "}", "{}", "{+}", "{-1}", "{3-}", "{3++}", "{3+} x", "3+}", "{3+",
        ] {
            assert_eq!(found(line), None, "{line}");
        }
    }

    #[tokio::test]
    async fn everything_announced_is_dropped_up_to_the_limit() {
        for (sent, limit, settled) in [
            ("X {3+}\r\nabc\r\n", 100, Settled::Clean),
            (
                "X {3+}\r\nabc {0+}\r\n ~{4+}\r\nabcd)\r\n",
                100,
                Settled::Clean,
            ),
            // The client waits for an invitation that it does not get.
            ("X {3+}\r\nabc {4}\r\n", 100, Settled::Clean),
            ("X {3+}\r\nabc\r\n", 3, Settled::Clean),
            ("X {3+}\r\nabc\r\n", 2, Settled::TooLarge),
            ("X {3+}\r\nabc {0+}\r\n\r\n", 3, Settled::TooLarge),
            ("X {3+}\r\nabc {4+}\r\nabcd\r\n", 12, Settled::TooLarge),
        ] {
            let (mut client, mut reader) = connection();
            client.write_all(sent.as_bytes()).await.unwrap();
            client.write_all(b"NEXT\r\n").await.unwrap();
            line(&mut reader, 100).await.unwrap();
            assert_eq!(reader.settle(limit).await.unwrap(), settled, "{sent}");
            if settled == Settled::Clean {
                assert_eq!(line(&mut reader, 100).await.unwrap(), b"NEXT\r\n", "{sent}");
            }
        }
        // The client leaves in between.
        let (mut client, mut reader) = connection();
        client.write_all(b"X {3+}\r\na").await.unwrap();
        drop(client);
        line(&mut reader, 100).await.unwrap();
        assert_eq!(reader.settle(100).await.unwrap(), Settled::Clean);
        assert!(line(&mut reader, 100).await.is_none());
    }

    #[tokio::test]
    async fn a_line_that_is_too_long_can_announce_a_literal() {
        let zeros = format!("{{{}3+}}", "0".repeat(100));
        for (end, settled) in [("{3+}", Settled::Clean), (&zeros, Settled::TooLarge)] {
            let (mut client, mut reader) = connection();
            let sent = format!("{} {end}\r\nabc\r\nNEXT\r\n", "x".repeat(20_000));
            client.write_all(sent.as_bytes()).await.unwrap();
            assert!(line(&mut reader, 50).await.is_none());
            assert!(reader.line.capacity() < 20_000, "it was kept");
            assert_eq!(reader.settle(100).await.unwrap(), settled);
            if settled == Settled::Clean {
                assert_eq!(line(&mut reader, 50).await.unwrap(), b"NEXT\r\n");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_takes_only_so_long() {
        let (mut client, mut reader) = connection();
        client.write_all(b"X {1000+}\r\n").await.unwrap();
        line(&mut reader, 100).await.unwrap();
        let client = tokio::spawn(async move {
            // Never silent for long.
            while client.write_all(b"a").await.is_ok() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let begun = tokio::time::Instant::now();
        assert_eq!(reader.settle(1000).await.unwrap(), Settled::TooSlow);
        assert_eq!(begun.elapsed().as_secs(), MAX_DROP_TIME.as_secs());
        client.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_line_has_time_to_send_what_is_dropped() {
        let (mut client, mut reader) = connection();
        const SIZE: usize = 3 << 20;
        let announced = format!("X {{{SIZE}+}}\r\n");
        client.write_all(announced.as_bytes()).await.unwrap();
        line(&mut reader, 100).await.unwrap();
        let begun = Instant::now();
        let client = tokio::spawn(async move {
            for _ in 0..SIZE / 4096 {
                client.write_all(&[b'a'; 4096]).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            // The time earned is no more than a pause may take.
            tokio::time::sleep(MAX_DROP_TIME - Duration::from_secs(5)).await;
            client.write_all(b"\r\nNEXT\r\n").await.unwrap();
            client
        });
        assert_eq!(reader.settle(SIZE).await.unwrap(), Settled::Clean);
        assert!(begun.elapsed() > 3 * MAX_DROP_TIME, "{:?}", begun.elapsed());
        assert_eq!(line(&mut reader, 100).await.unwrap(), b"NEXT\r\n");
        client.await.unwrap();
    }

    #[tokio::test]
    async fn only_what_was_announced_is_read_as_a_literal() {
        let (mut client, mut reader) = connection();
        client.write_all(b"X {3}\r\nabc\r\nNEXT\r\n").await.unwrap();
        line(&mut reader, 100).await.unwrap();
        let mut data = [0; 3];
        assert!(reader.read_literal(&mut data).await.is_err(), "not invited");
        reader.invite_literal().await.unwrap();
        assert!(reader.read_literal(&mut [0; 4]).await.is_err());
        reader.read_literal(&mut data).await.unwrap();
        assert_eq!(&data, b"abc");
        assert!(reader.read_literal(&mut data).await.is_err());
        assert_eq!(line(&mut reader, 100).await.unwrap(), b"\r\n");
    }

    #[tokio::test]
    async fn a_line_is_kept_when_reading_it_is_cancelled() {
        let (mut client, mut reader) = connection();
        client.write_all(b"DO").await.unwrap();
        let wait = Duration::from_millis(20);
        let first = tokio::time::timeout(wait, read_bounded_line(&mut reader, 100)).await;
        assert!(first.is_err());
        client.write_all(b"NE\r\n").await.unwrap();
        assert_eq!(line(&mut reader, 100).await.unwrap(), b"DONE\r\n");
    }
}
