use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{
    AsyncStream, MAX_AUTHENTICATED_LINE_BYTES,
    mailbox::{SelectedMailbox, SyncOptions},
    response::{Response, Status, StatusLine},
    session::{AUTOLOGOUT_BYE, SIGNED_OUT_BYE, SignIns},
    sync_selected_mailbox,
};

use super::context::UpdateContexts;

const SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// The session's active NOTIFY (RFC 5465), which reports during IDLE too.
pub(crate) struct Notify<'a> {
    pub(crate) notifier: &'a mut super::notify::Notifier,
    pub(crate) account: super::notify::Account<'a>,
    pub(crate) format: super::notify::Format,
}
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Completed,
    Disconnected,
}

pub(crate) async fn handle(
    reader: &mut BufReader<Box<dyn AsyncStream + Send + 'static>>,
    tag: &str,
    mail_root: &str,
    selected: &mut Option<SelectedMailbox>,
    contexts: &mut UpdateContexts,
    options: SyncOptions,
    max_duration: Duration,
    mut notify: Option<Notify<'_>>,
    access: &mut SignIns,
    db_path: Option<&str>,
) -> Result<Outcome> {
    let deadline = Instant::now() + max_duration;
    write(reader, Response::new().continuation("idling")).await?;

    // Synchronize after entering IDLE so changes racing with the continuation
    // cannot be missed before the periodic notification loop starts.
    report_changes(reader, mail_root, selected, contexts, options, &mut notify).await?;

    let mut keepalive_elapsed = Duration::ZERO;
    let mut line = Vec::new();
    let mut line_too_long = false;
    loop {
        match read_event(reader, &mut line, &mut line_too_long).await? {
            ReadEvent::Line => {
                let done = std::str::from_utf8(&line)
                    .ok()
                    .map(|line| line.trim_end_matches(['\r', '\n']))
                    .is_some_and(|line| line.eq_ignore_ascii_case("DONE"));
                let response = if done {
                    Response::new().status(StatusLine::tagged(tag, Status::Ok, "IDLE completed"))
                } else {
                    Response::new().status(StatusLine::tagged(tag, Status::Bad, "Expected DONE"))
                };
                write(reader, response).await?;
                return Ok(Outcome::Completed);
            }
            ReadEvent::Eof => return Ok(Outcome::Disconnected),
            ReadEvent::TooLong => {
                write(
                    reader,
                    Response::new().status(StatusLine::tagged(tag, Status::Bad, "Expected DONE")),
                )
                .await?;
                return Ok(Outcome::Completed);
            }
            ReadEvent::Tick => {
                if access.ended(db_path).await {
                    reader.get_mut().write_all(SIGNED_OUT_BYE).await?;
                    reader.get_mut().flush().await?;
                    return Ok(Outcome::Disconnected);
                }
                report_changes(reader, mail_root, selected, contexts, options, &mut notify).await?;
                if Instant::now() >= deadline {
                    // A client still idling after the autologout period is
                    // gone or broken (RFC 2177: re-issue IDLE every 29 min).
                    reader.get_mut().write_all(AUTOLOGOUT_BYE).await?;
                    reader.get_mut().flush().await?;
                    return Ok(Outcome::Disconnected);
                }
                keepalive_elapsed += SYNC_INTERVAL;
                if keepalive_elapsed >= KEEPALIVE_INTERVAL {
                    write(
                        reader,
                        Response::new().status(StatusLine::untagged(Status::Ok, "Still here")),
                    )
                    .await?;
                    keepalive_elapsed = Duration::ZERO;
                }
            }
        }
    }
}

async fn report_changes(
    reader: &mut BufReader<Box<dyn AsyncStream + Send + 'static>>,
    mail_root: &str,
    selected: &mut Option<SelectedMailbox>,
    contexts: &mut UpdateContexts,
    options: SyncOptions,
    notify: &mut Option<Notify<'_>>,
) -> Result<()> {
    let reported = match notify {
        Some(notify) => {
            notify
                .notifier
                .poll(
                    reader,
                    notify.account,
                    selected,
                    contexts,
                    options,
                    notify.format,
                    true,
                )
                .await
        }
        None => sync_selected_mailbox(reader, mail_root, selected, contexts, options).await,
    };
    // Tried again at the next turn.
    crate::unless_busy(reported)?;
    Ok(())
}

enum ReadEvent {
    Line,
    TooLong,
    Eof,
    Tick,
}

async fn read_event(
    reader: &mut BufReader<Box<dyn AsyncStream + Send + 'static>>,
    line: &mut Vec<u8>,
    too_long: &mut bool,
) -> std::io::Result<ReadEvent> {
    loop {
        let available = match tokio::time::timeout(SYNC_INTERVAL, reader.fill_buf()).await {
            Ok(result) => result?,
            Err(_) => return Ok(ReadEvent::Tick),
        };
        if available.is_empty() {
            return Ok(ReadEvent::Eof);
        }

        let consume = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|index| index + 1)
            .unwrap_or(available.len());
        let found_newline = available.get(consume.saturating_sub(1)) == Some(&b'\n');
        if !*too_long {
            if line.len().saturating_add(consume) > MAX_AUTHENTICATED_LINE_BYTES {
                *too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(&available[..consume]);
            }
        }
        reader.consume(consume);

        if found_newline {
            return Ok(if *too_long {
                ReadEvent::TooLong
            } else {
                ReadEvent::Line
            });
        }
    }
}

async fn write(
    reader: &mut BufReader<Box<dyn AsyncStream + Send + 'static>>,
    response: Response,
) -> Result<()> {
    reader
        .get_mut()
        .write_all(response.encode().as_bytes())
        .await?;
    reader.get_mut().flush().await?;
    Ok(())
}
