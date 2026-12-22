//! Scheduled sending: messages held until a release time (SMTP
//! FUTURERELEASE, RFC 4865; JMAP delayed send, RFC 8621 section 7).
//!
//! A held message is `<mail_root>/outbound/held/<id>.eml` with its envelope
//! in `<id>.json`, written last so a reader never sees half an entry. When
//! the time comes, the outbound worker hands it to the submission service
//! as the user who sent it (`local_submit`), so local and remote recipients,
//! rate limits, signing and filters are treated exactly as for mail sent
//! then. One recipient the service refuses does not keep the message from
//! the others: those it might take later are tried again for a while, and
//! for the rest a notice with the message goes to the sender's inbox. The
//! content is deleted only once every recipient or the sender has it.
//!
//! Release is at least once, like the outbound queue: an entry is claimed
//! (`<id>.sending`) before it is submitted and the claim removed right after
//! the submission service accepts it. A worker stopped in between returns
//! the claim at its next start and submits again, so a crash in that
//! moment can send a duplicate but never loses a message.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The longest a message may be held (RFC 4865 max-future-release-interval).
pub const MAX_HOLD_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Wait before retrying a release the submission service could not take. It
/// grows with the time spent trying, up to `MAX_RETRY_SECONDS`.
const RETRY_SECONDS: i64 = 5 * 60;
const MAX_RETRY_SECONDS: i64 = 60 * 60;
/// Temporary refusals become final after this long. (An unreachable service
/// is waited for as long as it takes: it is this server's own.)
const GIVE_UP_SECONDS: i64 = 2 * 24 * 60 * 60;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub id: String,
    /// The authenticated user the message is submitted as.
    pub user: String,
    pub mail_from: String,
    pub recipients: Vec<String>,
    /// Unix time to release at.
    pub release_at: i64,
    /// The JMAP EmailSubmission this is, if any.
    #[serde(default)]
    pub submission_id: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// When the sender wanted it sent, once `release_at` is a retry.
    #[serde(default)]
    pub scheduled_for: Option<i64>,
    /// Since when the service has refused it for now.
    #[serde(default)]
    pub refused_since: Option<i64>,
    /// Some recipients have it; `recipients` are those still waiting.
    #[serde(default)]
    pub partly_sent: bool,
}

fn held_dir(mail_root: &Path) -> PathBuf {
    mail_root.join("outbound").join("held")
}

fn valid_id(id: &str) -> bool {
    id.len() == 25 && id.starts_with('H') && id[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn paths(mail_root: &Path, id: &str) -> Result<(PathBuf, PathBuf)> {
    if !valid_id(id) {
        anyhow::bail!("invalid held message id");
    }
    let dir = held_dir(mail_root);
    Ok((
        dir.join(format!("{id}.eml")),
        dir.join(format!("{id}.json")),
    ))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Hold `data` for release at `held.release_at`; fills in and returns the id.
pub fn hold(mail_root: &Path, mut held: Held, data: &[u8]) -> Result<Held> {
    if held.recipients.is_empty() {
        anyhow::bail!("a held message needs recipients");
    }
    held.id = format!("H{:024x}", rand::random::<u128>() >> 32);
    let dir = held_dir(mail_root);
    std::fs::create_dir_all(&dir)?;
    let (eml, json) = paths(mail_root, &held.id)?;
    write_atomic(&eml, data)?;
    write_atomic(&json, serde_json::to_string(&held)?.as_bytes())?;
    Ok(held)
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    // `<id>.eml.tmp`, `<id>.json.tmp`: one temp file per target.
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// The held message `id`, if it is still waiting.
pub fn get(mail_root: &Path, id: &str) -> Result<Option<Held>> {
    let (_, json) = paths(mail_root, id)?;
    match std::fs::read_to_string(&json) {
        Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Cancel a held message; false when it was already released or gone.
pub fn cancel(mail_root: &Path, id: &str) -> Result<bool> {
    let (eml, json) = paths(mail_root, id)?;
    match std::fs::remove_file(&json) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    let _ = std::fs::remove_file(eml);
    Ok(true)
}

/// Return claims a stopped worker left behind (`<id>.sending`) to the
/// waiting entries, so their messages are released after all. Call before
/// the first `release_due` of a worker.
pub fn recover(mail_root: &Path) -> Result<usize> {
    let dir = held_dir(mail_root);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let mut recovered = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("sending") {
            continue;
        }
        let json = path.with_extension("json");
        if !json.exists() {
            std::fs::rename(&path, &json)?;
            recovered += 1;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(recovered)
}

/// How many messages `user` has waiting (to bound what one user can hold).
pub fn count_for(mail_root: &Path, user: &str) -> Result<usize> {
    Ok(waiting_for(mail_root, user)?.len())
}

/// The messages `user` has waiting, soonest first.
pub fn waiting_for(mail_root: &Path, user: &str) -> Result<Vec<Held>> {
    let mut held = due(mail_root, i64::MAX)?;
    held.retain(|held| held.user.eq_ignore_ascii_case(user));
    Ok(held)
}

/// The content of the held message `id`, if it is still waiting.
pub fn message(mail_root: &Path, id: &str) -> Result<Option<Vec<u8>>> {
    let (eml, _) = paths(mail_root, id)?;
    match std::fs::read(&eml) {
        Ok(data) => Ok(Some(data)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The most messages one user may have waiting. The submission caps apply
/// when they are released; this keeps a user from piling up a backlog.
pub const MAX_HELD_PER_USER: usize = 200;

/// Held messages whose time has come.
pub fn due(mail_root: &Path, at: i64) -> Result<Vec<Held>> {
    let dir = held_dir(mail_root);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(held) = serde_json::from_str::<Held>(&text) else {
            continue;
        };
        if held.release_at <= at && valid_id(&held.id) {
            out.push(held);
        }
    }
    out.sort_by_key(|held| held.release_at);
    Ok(out)
}

/// Mark a JMAP submission as sent once its message is released.
fn finish_submission(mail_root: &Path, held: &Held) {
    let (Some(submission), Some((local, domain))) =
        (&held.submission_id, held.user.split_once('@'))
    else {
        return;
    };
    let finished = (|| -> Result<()> {
        let conn = crate::jmap::store::open(mail_root, domain, local)?;
        conn.execute(
            "UPDATE jmap_submissions SET undo_status = 'final' WHERE id = ?1",
            rusqlite::params![submission],
        )?;
        crate::jmap::store::log_change(&conn, "EmailSubmission", submission, false, false)
    })();
    if let Err(error) = finished {
        crate::structured_log!("warn", "outbound", "held_submission_update_failed", {
            "submission": submission,
            "error": format!("{error:#}"),
        });
    }
}

/// A recipient the message will not reach, and why.
type Failed = (String, String);

/// Tell the sender in their inbox which recipients a scheduled message was
/// not sent to, with the message attached. `others` says what became of the
/// recipients not listed, if there are any.
fn notify_refusal(
    mail_root: &Path,
    held: &Held,
    failed: &[Failed],
    others: &str,
    data: &[u8],
) -> Result<()> {
    let (local, domain) = held
        .user
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("invalid user {:?}", held.user))?;
    let boundary = format!("=_held_{:032x}", rand::random::<u128>());
    let release =
        chrono::DateTime::from_timestamp(held.scheduled_for.unwrap_or(held.release_at), 0)
            .map(|at| at.to_rfc2822())
            .unwrap_or_default();
    let list: String = failed
        .iter()
        .map(|(address, reason)| format!("  {address}: {reason}\r\n"))
        .collect();
    let mut notice = format!(
        "From: Mail Delivery System <postmaster@{domain}>\r\nTo: {user}\r\n\
         Subject: Scheduled message not sent{to_all}\r\nDate: {date}\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n\
         Your message scheduled for {release} was not sent to:\r\n\r\n{list}\r\n\
         {others}The message is attached.\r\n\r\n\
         --{boundary}\r\nContent-Type: message/rfc822\r\n\
         Content-Transfer-Encoding: 8bit\r\nContent-Disposition: attachment\r\n\r\n",
        user = held.user,
        to_all = if others.is_empty() {
            ""
        } else {
            " to everyone"
        },
        date = chrono::Utc::now().to_rfc2822(),
    )
    .into_bytes();
    notice.extend_from_slice(data);
    notice.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    crate::imap_state::deliver_message(mail_root, domain, local, &notice).map(|_| ())
}

/// What one release attempt came to.
#[derive(Default)]
struct Attempt {
    /// The service took the message for at least one recipient.
    accepted: bool,
    /// Recipients to try again.
    waiting: Vec<String>,
    failed: Vec<Failed>,
    /// The service was reached, and refused some recipients only for now.
    refused_for_now: bool,
    error: Option<String>,
}

impl Attempt {
    fn of(
        held: &Held,
        result: Result<Vec<crate::local_submit::RefusedRecipient>>,
        now: i64,
    ) -> Self {
        let give_up = held
            .refused_since
            .is_some_and(|since| now - since >= GIVE_UP_SECONDS);
        let mut attempt = Self {
            accepted: result.is_ok(),
            error: result.as_ref().err().map(|error| format!("{error:#}")),
            ..Default::default()
        };
        let refused = match result {
            Ok(refused) => refused,
            Err(error) => match error.downcast::<crate::local_submit::Refused>() {
                Ok(refused) if refused.recipients.is_empty() => {
                    // The message as a whole.
                    if refused.is_temporary() && !give_up {
                        attempt.refused_for_now = true;
                        attempt.waiting = held.recipients.clone();
                    } else {
                        let reason = refused.to_string();
                        attempt.failed = held
                            .recipients
                            .iter()
                            .map(|address| (address.clone(), reason.clone()))
                            .collect();
                    }
                    return attempt;
                }
                Ok(refused) => refused.recipients,
                Err(_) => {
                    attempt.waiting = held.recipients.clone();
                    return attempt;
                }
            },
        };
        for recipient in refused {
            attempt.error.get_or_insert_with(|| recipient.to_string());
            if recipient.is_temporary() && !give_up {
                attempt.refused_for_now = true;
                attempt.waiting.push(recipient.address);
            } else {
                attempt.failed.push((
                    recipient.address,
                    format!("{} {}", recipient.code, recipient.text),
                ));
            }
        }
        attempt
    }
}

/// Submit every due held message; returns how many reached the service. See
/// the module documentation for what happens to refused recipients.
pub async fn release_due(mail_root: &Path, submission: std::net::SocketAddr) -> Result<usize> {
    let root = mail_root.to_path_buf();
    let due = tokio::task::spawn_blocking(move || due(&root, now())).await??;
    let mut released = 0;
    for held in due {
        let (eml, json) = paths(mail_root, &held.id)?;
        let Ok(data) = tokio::fs::read(&eml).await else {
            continue;
        };
        // Claim the entry so a second worker cannot send it too.
        let claimed = json.with_extension("sending");
        if tokio::fs::rename(&json, &claimed).await.is_err() {
            continue;
        }
        let result = crate::local_submit::submit_to_accepted(
            submission,
            mail_root,
            &held.user,
            &held.mail_from,
            &held.recipients,
            &data,
        )
        .await;
        let attempt = Attempt::of(&held, result, now());
        released += usize::from(attempt.accepted);
        let root = mail_root.to_path_buf();
        // Should this fail, the claim stays and `recover` returns it at the
        // next start.
        let settled =
            tokio::task::spawn_blocking(move || settle(&root, held, attempt, &data)).await?;
        if let Err(error) = settled {
            crate::structured_log!("error", "outbound", "held_requeue_failed", {
                "claim": claimed.display().to_string(),
                "error": format!("{error:#}"),
            });
        }
    }
    Ok(released)
}

/// Finish a claimed entry after an attempt: report the recipients that
/// failed, and keep the message for those still waiting.
fn settle(mail_root: &Path, mut held: Held, mut attempt: Attempt, data: &[u8]) -> Result<()> {
    let (eml, json) = paths(mail_root, &held.id)?;
    let claimed = json.with_extension("sending");
    let now = now();
    let first_sent = attempt.accepted && !held.partly_sent;
    if attempt.accepted {
        crate::structured_log!("info", "outbound", "held_message_released", {
            "id": held.id,
            "user": held.user,
            "recipients": held.recipients.len() - attempt.waiting.len() - attempt.failed.len(),
        });
        held.partly_sent = true;
    }
    let mut unreported = false;
    if !attempt.failed.is_empty() {
        crate::structured_log!("warn", "outbound", "held_message_refused", {
            "id": held.id,
            "user": held.user,
            "recipients": attempt.failed.len(),
            "error": attempt.error,
        });
        let others = match (held.partly_sent, attempt.waiting.is_empty()) {
            (false, true) => "",
            (true, true) => "The other recipients were sent the message.\r\n\r\n",
            (_, false) => {
                "For other recipients the server is still trying. You will hear about those it \
                 cannot reach.\r\n\r\n"
            }
        };
        if let Err(error) = notify_refusal(mail_root, &held, &attempt.failed, others, data) {
            // The sender's own mailbox may be full. The message is not
            // dropped behind their back: these recipients are tried, and
            // reported, again.
            crate::structured_log!("warn", "outbound", "held_notice_failed", {
                "id": held.id,
                "user": held.user,
                "error": format!("{error:#}"),
            });
            unreported = true;
            attempt
                .waiting
                .extend(attempt.failed.drain(..).map(|(address, _)| address));
        }
    }
    if attempt.waiting.is_empty() {
        let _ = std::fs::remove_file(&claimed);
        let _ = std::fs::remove_file(&eml);
        if first_sent || !held.partly_sent {
            finish_submission(mail_root, &held);
        }
        return Ok(());
    }
    if first_sent {
        // It can no longer be unsent.
        finish_submission(mail_root, &held);
    }
    held.scheduled_for.get_or_insert(held.release_at);
    if attempt.refused_for_now {
        held.refused_since.get_or_insert(now);
    }
    let delay = if unreported {
        MAX_RETRY_SECONDS
    } else {
        held.refused_since
            .map_or(0, |since| now - since)
            .clamp(RETRY_SECONDS, MAX_RETRY_SECONDS)
    };
    held.release_at = now + delay;
    held.recipients = attempt.waiting;
    held.last_error = attempt.error;
    write_atomic(&json, &serde_json::to_vec(&held)?)?;
    let _ = std::fs::remove_file(&claimed);
    crate::structured_log!("warn", "outbound", "held_message_retry", {
        "id": held.id,
        "recipients": held.recipients.len(),
        "error": held.last_error,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(release_at: i64) -> Held {
        Held {
            user: "user@example.test".to_string(),
            mail_from: "user@example.test".to_string(),
            recipients: vec!["to@remote.test".to_string()],
            release_at,
            ..Default::default()
        }
    }

    /// A submission service answering RCPT with `rcpt_reply`; reports the
    /// envelope lines it saw.
    async fn fake_submission(
        rcpt_reply: &'static [u8],
    ) -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<Vec<String>>,
    ) {
        fake_service(move |_| rcpt_reply, b"250 ok\r\n").await
    }

    async fn fake_service(
        rcpt_reply: impl Fn(&str) -> &'static [u8] + Send + 'static,
        data_reply: &'static [u8],
    ) -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<Vec<String>>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                write.write_all(b"220 test\r\n").await.unwrap();
                let mut seen = Vec::new();
                let mut in_data = false;
                while let Ok(Some(line)) = lines.next_line().await {
                    if in_data {
                        if line == "." {
                            in_data = false;
                            write.write_all(data_reply).await.unwrap();
                        }
                        continue;
                    }
                    let reply: &[u8] = if line.starts_with("RCPT") {
                        seen.push(line.clone());
                        rcpt_reply(&line)
                    } else if line.starts_with("MAIL") {
                        seen.push(line.clone());
                        b"250 ok\r\n"
                    } else if line.starts_with("AUTH") {
                        b"235 ok\r\n"
                    } else if line == "DATA" {
                        in_data = true;
                        b"354 go\r\n"
                    } else if line == "QUIT" {
                        let _ = write.write_all(b"221 bye\r\n").await;
                        break;
                    } else {
                        b"250 ok\r\n"
                    };
                    write.write_all(reply).await.unwrap();
                }
                let _ = tx.send(seen);
            }
        });
        (address, rx)
    }

    #[tokio::test]
    async fn release_submits_as_the_sender_and_reports_refusals() {
        let dir = tempfile::tempdir().unwrap();
        crate::imap_state::init_account(dir.path(), "example.test", "user").unwrap();
        let (address, mut seen) = fake_submission(b"250 ok\r\n").await;
        hold(dir.path(), held(now() - 1), b"Subject: now\r\n\r\nx").unwrap();
        assert_eq!(release_due(dir.path(), address).await.unwrap(), 1);
        let envelope = seen.recv().await.unwrap();
        assert_eq!(envelope[0], "MAIL FROM:<user@example.test>");
        assert_eq!(envelope[1], "RCPT TO:<to@remote.test>");
        assert!(due(dir.path(), now() + 1).unwrap().is_empty());

        let (address, _) = fake_submission(b"550 5.1.1 no such user\r\n").await;
        hold(dir.path(), held(now() - 1), b"Subject: now\r\n\r\nx").unwrap();
        assert_eq!(release_due(dir.path(), address).await.unwrap(), 0);
        assert!(due(dir.path(), now() + 1).unwrap().is_empty());
        let inbox = crate::imap_state::load_folder(dir.path(), "example.test", "user", "INBOX")
            .unwrap()
            .1;
        let notice = std::fs::read_to_string(&inbox[0].path).unwrap();
        assert!(notice.contains("Scheduled message not sent"), "{notice}");
        assert!(notice.contains("no such user"), "{notice}");
        assert!(notice.contains("\r\nSubject: now\r\n\r\nx"), "{notice}");
    }

    fn inbox(root: &Path) -> Vec<String> {
        crate::imap_state::load_folder(root, "example.test", "user", "INBOX")
            .unwrap()
            .1
            .iter()
            .map(|message| std::fs::read_to_string(&message.path).unwrap())
            .collect()
    }

    /// Make the waiting entry due, as if refused for `age` seconds.
    fn wind(root: &Path, id: &str, age: i64) -> Held {
        let mut entry = get(root, id).unwrap().unwrap();
        let shown = entry.clone();
        entry.release_at = now() - 1;
        entry.refused_since = entry.refused_since.map(|_| now() - age);
        let (_, json) = paths(root, id).unwrap();
        write_atomic(&json, &serde_json::to_vec(&entry).unwrap()).unwrap();
        shown
    }

    #[tokio::test]
    async fn refused_recipients_do_not_keep_the_message_from_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        crate::imap_state::init_account(root, "example.test", "user").unwrap();
        let (address, mut seen) = fake_service(
            |line| {
                if line.contains("gone@") {
                    b"550 5.1.1 No such user\r\n"
                } else if line.contains("full@") {
                    b"452 4.2.2 Mailbox storage limit exceeded\r\n"
                } else {
                    b"250 ok\r\n"
                }
            },
            b"250 ok\r\n",
        )
        .await;
        let mut message = held(now() - 1);
        let scheduled = message.release_at;
        message.recipients = [
            "friend@them.test",
            "gone@example.test",
            "full@example.test",
            "bad",
        ]
        .map(String::from)
        .to_vec();
        let id = hold(root, message, b"Subject: plan\r\n\r\nthe plan\r\n")
            .unwrap()
            .id;
        assert_eq!(release_due(root, address).await.unwrap(), 1);
        assert_eq!(seen.recv().await.unwrap().len(), 4);

        // Reported at once, with the message; the full mailbox is tried again.
        let notices = inbox(root);
        assert_eq!(notices.len(), 1);
        assert!(
            notices[0].contains("not sent to everyone"),
            "{}",
            notices[0]
        );
        assert!(
            notices[0].contains("gone@example.test: 550 5.1.1"),
            "{}",
            notices[0]
        );
        assert!(notices[0].contains("bad: 553"), "{}", notices[0]);
        assert!(!notices[0].contains("full@example.test"), "{}", notices[0]);
        assert!(notices[0].contains("\r\nthe plan\r\n"), "{}", notices[0]);
        let waiting = wind(root, &id, GIVE_UP_SECONDS - 60);
        assert_eq!(waiting.recipients, ["full@example.test"]);
        assert_eq!(waiting.scheduled_for, Some(scheduled));
        assert!(waiting.partly_sent && waiting.release_at > now());

        // Only the one left is tried, and not forever.
        assert_eq!(release_due(root, address).await.unwrap(), 0);
        assert_eq!(seen.recv().await.unwrap().len(), 2);
        assert_eq!(inbox(root).len(), 1);
        wind(root, &id, GIVE_UP_SECONDS);
        assert_eq!(release_due(root, address).await.unwrap(), 0);
        let notices = inbox(root);
        assert_eq!(notices.len(), 2);
        assert!(
            notices[1].contains("full@example.test: 452 4.2.2"),
            "{}",
            notices[1]
        );
        assert!(notices[1].contains("\r\nthe plan\r\n"), "{}", notices[1]);
        assert!(get(root, &id).unwrap().is_none());
        assert!(message_files(root).is_empty());
    }

    fn message_files(root: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(held_dir(root))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    #[tokio::test]
    async fn a_busy_service_only_delays_the_message() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        crate::imap_state::init_account(root, "example.test", "user").unwrap();
        let (address, _seen) =
            fake_service(|_| b"250 ok\r\n", b"452 4.3.1 Too many large messages\r\n").await;
        let id = hold(root, held(now() - 1), b"Subject: x\r\n\r\nx")
            .unwrap()
            .id;
        assert_eq!(release_due(root, address).await.unwrap(), 0);
        let waiting = get(root, &id).unwrap().unwrap();
        assert_eq!(waiting.recipients, ["to@remote.test"]);
        assert!(waiting.last_error.unwrap().contains("4.3.1"));
        assert!(!waiting.partly_sent);
        assert!(message(root, &id).unwrap().is_some());
        assert!(inbox(root).is_empty());
    }

    #[tokio::test]
    async fn a_message_the_sender_cannot_get_back_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        crate::imap_state::init_account(root, "example.test", "user").unwrap();
        crate::imap_state::set_storage_quota(root, "example.test", "user", Some(10)).unwrap();
        let (address, _seen) = fake_submission(b"550 5.1.1 no such user\r\n").await;
        let id = hold(root, held(now() - 1), b"Subject: x\r\n\r\nx")
            .unwrap()
            .id;
        release_due(root, address).await.unwrap();
        assert!(inbox(root).is_empty());
        assert!(message(root, &id).unwrap().is_some());
        wind(root, &id, 0);

        crate::imap_state::set_storage_quota(root, "example.test", "user", None).unwrap();
        release_due(root, address).await.unwrap();
        assert_eq!(inbox(root).len(), 1);
        assert!(message_files(root).is_empty());
    }

    #[test]
    fn held_messages_wait_for_their_time_and_can_be_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let later = hold(dir.path(), held(now() + 3600), b"Subject: later\r\n\r\nx").unwrap();
        let soon = hold(dir.path(), held(now() - 1), b"Subject: now\r\n\r\nx").unwrap();
        let ready = due(dir.path(), now()).unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].id, soon.id);
        assert!(get(dir.path(), &later.id).unwrap().is_some());
        assert!(cancel(dir.path(), &later.id).unwrap());
        assert!(!cancel(dir.path(), &later.id).unwrap());
        assert!(get(dir.path(), &later.id).unwrap().is_none());
        assert!(cancel(dir.path(), "../../etc/passwd").is_err());
    }

    #[test]
    fn claims_left_by_a_stopped_worker_are_recovered() {
        let dir = tempfile::tempdir().unwrap();
        let entry = hold(dir.path(), held(now() - 1), b"Subject: x\r\n\r\nx").unwrap();
        let (_, json) = paths(dir.path(), &entry.id).unwrap();
        std::fs::rename(&json, json.with_extension("sending")).unwrap();
        assert!(due(dir.path(), now()).unwrap().is_empty());
        assert_eq!(recover(dir.path()).unwrap(), 1);
        assert_eq!(due(dir.path(), now()).unwrap().len(), 1);
        assert_eq!(count_for(dir.path(), "USER@example.test").unwrap(), 1);
    }
}
