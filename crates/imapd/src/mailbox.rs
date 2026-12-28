use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_ENGINE;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::AsyncStream;
use rmail_common::address_list;
use rmail_common::maildir::{open_message_file, read_message_file};
use rmail_common::mime_section::{
    MAX_PARAMS, MAX_PARSED_HEADER, MimeNode, Structured, decode_charset, header_bytes,
    header_end_from, header_fields, locate_mime_part, parse_mime_tree, parsed_header,
    split_header_body,
};
use rmail_common::sqlite_pool::is_busy;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader};

const FETCH_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct SelectedMailbox {
    pub(crate) domain: String,
    pub(crate) local: String,
    /// The mailbox name in the storing account (see `domain` and `local`).
    pub(crate) mailbox: String,
    /// The name the client selected, which differs from `mailbox` for a
    /// mailbox shared by another account.
    pub(crate) name: String,
    /// The user's RFC 4314 rights on the mailbox.
    pub(crate) rights: rmail_common::acl::Rights,
    pub(crate) uidvalidity: u64,
    pub(crate) uidnext: u64,
    pub(crate) highest_modseq: u64,
    /// See [`rmail_common::imap_state::Folder::layout`].
    pub(crate) layout: u64,
    /// RFC 8474 MAILBOXID.
    pub(crate) mailbox_id: String,
    pub(crate) read_only: bool,
    /// `(uid, path, flags, modseq)` by ascending UID; the position is the
    /// message sequence number (RFC 3501 section 2.3.1.2).
    pub(crate) msgs: Vec<(u64, PathBuf, Vec<String>, u64)>,
    pub(crate) internal_dates: HashMap<u64, (i64, i32)>,
    pub(crate) save_dates: HashMap<u64, i64>,
    pub(crate) sizes: HashMap<u64, u64>,
    /// RFC 8474 EMAILID by UID.
    pub(crate) email_ids: HashMap<u64, String>,
    pub(crate) recent_uids: HashSet<u64>,
    /// Messages expunged elsewhere whose EXPUNGE is still pending.
    pub(crate) expunged: HashSet<u64>,
}

/// How pending changes are reported to the client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SyncOptions {
    /// Report messages expunged by other sessions (EXPUNGE or VANISHED).
    /// RFC 3501 §7.4.1 / RFC 9051 §7.5.1 forbid this while a FETCH, STORE
    /// or SEARCH that uses sequence numbers is in progress; the expunged
    /// messages then keep their sequence slots until a later command.
    pub(crate) allow_expunge: bool,
    pub(crate) qresync: bool,
    /// Every untagged FETCH carries MODSEQ once CONDSTORE is enabled
    /// (RFC 7162 §3.2).
    pub(crate) condstore: bool,
    /// IMAP4rev2 has no RECENT response and no \Recent flag.
    pub(crate) imap4rev2: bool,
    /// RFC 9586: UIDFETCH replaces FETCH and VANISHED replaces EXPUNGE.
    pub(crate) uidonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MailboxSyncEvent {
    Exists(usize),
    Expunge {
        seq: usize,
        uid: u64,
    },
    FetchFlags {
        seq: usize,
        uid: u64,
        flags: Vec<String>,
        modseq: u64,
    },
    Recent(usize),
}

impl MailboxSyncEvent {
    pub(crate) fn response_line(&self, options: SyncOptions) -> String {
        match self {
            MailboxSyncEvent::Exists(count) => format!("* {} EXISTS\r\n", count),
            MailboxSyncEvent::Expunge { seq, uid } => {
                if options.qresync || options.uidonly {
                    format!("* VANISHED {}\r\n", uid)
                } else {
                    format!("* {} EXPUNGE\r\n", seq)
                }
            }
            MailboxSyncEvent::FetchFlags {
                seq,
                uid,
                flags,
                modseq,
            } => {
                if options.uidonly {
                    // RFC 9586 §3.6: the UID leads the response instead.
                    let modseq = if options.condstore {
                        format!(" MODSEQ ({modseq})")
                    } else {
                        String::new()
                    };
                    format!(
                        "* {} UIDFETCH (FLAGS ({}){})\r\n",
                        uid,
                        flags.join(" "),
                        modseq
                    )
                } else if options.condstore {
                    format!(
                        "* {} FETCH (FLAGS ({}) UID {} MODSEQ ({}))\r\n",
                        seq,
                        flags.join(" "),
                        uid,
                        modseq
                    )
                } else {
                    format!(
                        "* {} FETCH (FLAGS ({}) UID {})\r\n",
                        seq,
                        flags.join(" "),
                        uid
                    )
                }
            }
            MailboxSyncEvent::Recent(count) => format!("* {count} RECENT\r\n"),
        }
    }
}

impl SelectedMailbox {
    /// What `*` stands for in a UID set: the highest UID in the client's
    /// view of the mailbox, or 0 when it is empty.
    pub(crate) fn highest_uid(&self) -> u64 {
        self.msgs.last().map_or(0, |message| message.0)
    }

    /// The values `*` takes in the sets of a search.
    pub(crate) fn set_bounds(&self) -> crate::parser::SetBounds {
        crate::parser::SetBounds {
            messages: self.msgs.len() as u64,
            highest_uid: self.highest_uid(),
        }
    }

    /// The message was expunged by another session but its expunge has not
    /// been reported yet, so it still occupies a sequence number.
    pub(crate) fn is_expunged(&self, uid: u64) -> bool {
        self.expunged.contains(&uid)
    }

    /// Record flag changes this session made itself (STORE, implicit \Seen);
    /// the client already saw them in the command's own responses.
    pub(crate) fn apply_flag_updates(&mut self, updates: &[(u64, Vec<String>, u64)]) {
        for (uid, flags, modseq) in updates {
            if let Some(message) = self.msgs.iter_mut().find(|message| message.0 == *uid) {
                message.2 = flags.clone();
                message.3 = *modseq;
            }
        }
    }

    /// Drop messages whose removal this session already reported (EXPUNGE,
    /// MOVE).
    pub(crate) fn remove_reported(&mut self, uids: &[u64]) {
        let removed = uids.iter().copied().collect::<HashSet<_>>();
        self.msgs.retain(|message| !removed.contains(&message.0));
        for uid in &removed {
            self.internal_dates.remove(uid);
            self.save_dates.remove(uid);
            self.sizes.remove(uid);
            self.email_ids.remove(uid);
            self.recent_uids.remove(uid);
            self.expunged.remove(uid);
        }
    }
}

pub(crate) async fn load_selected_mailbox(
    mail_root: &str,
    address: &str,
    mailbox: &str,
) -> Result<SelectedMailbox> {
    let at = address
        .find('@')
        .ok_or_else(|| anyhow!("invalid mailbox address"))?;
    let local = address[..at].to_string();
    let domain = address[at + 1..].to_string();
    let mail_root = mail_root.to_string();
    let domain_c = domain.clone();
    let local_c = local.clone();
    let mailbox = rmail_common::maildir::normalize_mailbox_name(mailbox)?;
    match tokio::task::spawn_blocking(move || {
        let (folder, state_msgs) = rmail_common::imap_state::load_folder(
            Path::new(&mail_root),
            &domain_c,
            &local_c,
            &mailbox,
        )?;
        let internal_dates = state_msgs
            .iter()
            .map(|message| (message.uid, (message.internaldate, message.internaldate_tz)))
            .collect();
        let save_dates = state_msgs
            .iter()
            .map(|message| (message.uid, message.save_date))
            .collect();
        let sizes = state_msgs
            .iter()
            .map(|message| (message.uid, message.size))
            .collect();
        let email_ids = state_msgs
            .iter()
            .map(|message| (message.uid, message.email_id.clone()))
            .collect();
        let msgs = state_msgs
            .into_iter()
            .map(|message| (message.uid, message.path, message.flags, message.modseq))
            .collect();
        Ok(SelectedMailbox {
            domain: domain_c,
            local: local_c,
            name: mailbox.clone(),
            mailbox,
            rights: rmail_common::acl::Rights::ALL,
            uidvalidity: folder.uidvalidity,
            uidnext: folder.uidnext,
            highest_modseq: folder.highest_modseq,
            layout: folder.layout,
            mailbox_id: folder.mailbox_id,
            read_only: false,
            msgs,
            internal_dates,
            save_dates,
            sizes,
            email_ids,
            recent_uids: HashSet::new(),
            expunged: HashSet::new(),
        })
    })
    .await
    {
        Ok(Ok(sel)) => Ok(sel),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(anyhow!("task join error: {}", e)),
    }
}

/// Whether synchronizing would change nothing: the folder in storage is in
/// the state `selected` was loaded from, and no expunge waits to be reported.
///
/// An idle session asks this every second, so it must not load the mailbox
/// or take the write lock. Every error counts as a change: the full
/// synchronization then meets it again and reports it.
pub(crate) async fn is_current(mail_root: &str, selected: &SelectedMailbox) -> Result<bool> {
    if !selected.expunged.is_empty() {
        return Ok(false);
    }
    let root = mail_root.to_string();
    let domain = selected.domain.clone();
    let local = selected.local.clone();
    let mailbox = selected.mailbox.clone();
    let token = tokio::task::spawn_blocking(move || {
        rmail_common::folder_sync::current_token(Path::new(&root), &domain, &local, &mailbox)
    })
    .await?;
    // Loading the mailbox would only wait for the same once more.
    if let Err(error) = &token
        && is_busy(error)
    {
        return token.map(|_| false);
    }
    Ok(matches!(token, Ok(Some(token)) if !token.recent
        && token.mailbox_id == selected.mailbox_id
        && token.uidvalidity == selected.uidvalidity
        && token.uidnext == selected.uidnext
        && token.highest_modseq == selected.highest_modseq
        && token.layout == selected.layout))
}

pub(crate) async fn refresh_selected_mailbox(
    mail_root: &str,
    selected: &SelectedMailbox,
    options: SyncOptions,
) -> Result<(SelectedMailbox, Vec<MailboxSyncEvent>)> {
    // Claim before loading: the claim imports new deliveries, so every
    // claimed UID is in the loaded view. Claiming after the load could take
    // a message that arrived in between, which `reconcile` would then drop
    // from the recent set for good. A later arrival stays recent in storage
    // and is claimed by the next refresh.
    let claimed = claim_recent_uids(
        mail_root,
        &selected.domain,
        &selected.local,
        &selected.mailbox,
    )
    .await?;
    let address = format!("{}@{}", selected.local, selected.domain);
    let mut refreshed = load_selected_mailbox(mail_root, &address, &selected.mailbox).await?;
    if refreshed.uidvalidity != selected.uidvalidity {
        // Another folder has the name now, or the account came back out of a
        // backup. The client goes on naming messages by the UIDs it knows, and
        // there is no way to tell it that they mean others: it has to select
        // the folder again, so the session ends as with one that is gone.
        return Err(rmail_common::imap_state::FolderReplaced.into());
    }
    refreshed.read_only = selected.read_only;
    refreshed.name = selected.name.clone();
    refreshed.rights = selected.rights;
    refreshed.recent_uids = selected.recent_uids.clone();
    refreshed.recent_uids.extend(claimed);
    Ok(reconcile(selected, refreshed, options))
}

/// Compare the client's view (`selected`) with the current storage state
/// (`fresh`) and produce the untagged responses that bring the client up to
/// date, together with the new view.
pub(crate) fn reconcile(
    selected: &SelectedMailbox,
    mut fresh: SelectedMailbox,
    options: SyncOptions,
) -> (SelectedMailbox, Vec<MailboxSyncEvent>) {
    let fresh_uids = fresh
        .msgs
        .iter()
        .map(|message| message.0)
        .collect::<HashSet<_>>();
    let vanished = selected
        .msgs
        .iter()
        .enumerate()
        .filter(|(_, message)| !fresh_uids.contains(&message.0))
        .map(|(index, message)| (index + 1, message.0))
        .collect::<Vec<_>>();

    let mut events = Vec::new();
    let reported_expunges = if options.allow_expunge {
        // Highest sequence first so earlier numbers stay valid.
        for (seq, uid) in vanished.iter().rev() {
            events.push(MailboxSyncEvent::Expunge {
                seq: *seq,
                uid: *uid,
            });
        }
        vanished.len()
    } else {
        // Keep the vanished messages in their slots until an expunge may be
        // reported. New arrivals always have higher UIDs, so ordering by UID
        // preserves the client's numbering.
        for (_, uid) in &vanished {
            if let Some(message) = selected.msgs.iter().find(|message| message.0 == *uid) {
                fresh.msgs.push(message.clone());
            }
            if let Some(date) = selected.internal_dates.get(uid) {
                fresh.internal_dates.insert(*uid, *date);
            }
            if let Some(date) = selected.save_dates.get(uid) {
                fresh.save_dates.insert(*uid, *date);
            }
            if let Some(size) = selected.sizes.get(uid) {
                fresh.sizes.insert(*uid, *size);
            }
            if let Some(email_id) = selected.email_ids.get(uid) {
                fresh.email_ids.insert(*uid, email_id.clone());
            }
            fresh.expunged.insert(*uid);
        }
        fresh.msgs.sort_by_key(|message| message.0);
        0
    };
    fresh.recent_uids.retain(|uid| {
        fresh
            .msgs
            .iter()
            .any(|(message_uid, _, _, _)| message_uid == uid)
    });

    // EXISTS follows the EXPUNGEs, and compares against the count the client
    // holds after applying them (arrivals may cancel out expunges).
    if fresh.msgs.len() != selected.msgs.len() - reported_expunges {
        events.push(MailboxSyncEvent::Exists(fresh.msgs.len()));
    }
    if !options.imap4rev2 && fresh.recent_uids.len() != selected.recent_uids.len() {
        events.push(MailboxSyncEvent::Recent(fresh.recent_uids.len()));
    }

    let old_flags = selected
        .msgs
        .iter()
        .map(|(uid, _, flags, _)| (*uid, flags))
        .collect::<HashMap<_, _>>();
    for (index, (uid, _, flags, modseq)) in fresh.msgs.iter().enumerate() {
        if fresh.expunged.contains(uid) {
            continue;
        }
        let Some(previous) = old_flags.get(uid) else {
            continue;
        };
        if *previous == flags {
            continue;
        }
        let mut flags = flags.clone();
        if !options.imap4rev2 && fresh.recent_uids.contains(uid) {
            flags.push("\\Recent".to_string());
            flags.sort();
            flags.dedup();
        }
        events.push(MailboxSyncEvent::FetchFlags {
            seq: index + 1,
            uid: *uid,
            flags,
            modseq: *modseq,
        });
    }

    (fresh, events)
}

pub(crate) async fn claim_recent_uids(
    mail_root: &str,
    domain: &str,
    local: &str,
    mailbox: &str,
) -> Result<Vec<u64>> {
    let root = mail_root.to_string();
    let domain = domain.to_string();
    let local = local.to_string();
    let mailbox = mailbox.to_string();
    tokio::task::spawn_blocking(move || {
        rmail_common::imap_state::claim_recent_uids(Path::new(&root), &domain, &local, &mailbox)
    })
    .await
    .map_err(|error| anyhow!("task join error: {error}"))?
}

pub(crate) fn address_parts(address: &str) -> Result<(String, String)> {
    let at = address
        .find('@')
        .ok_or_else(|| anyhow!("invalid mailbox address"))?;
    Ok((address[..at].to_string(), address[at + 1..].to_string()))
}

pub(crate) fn decode_wire_mailbox_name(name: &str, utf8_accept: bool) -> Result<String> {
    if !utf8_accept && name.contains('&') {
        rmail_common::maildir::imap_utf7_to_utf8(name)
    } else {
        Ok(name.to_string())
    }
}

pub(crate) fn quote_wire_mailbox_name(name: &str, utf8_accept: bool) -> String {
    let wire_name = if utf8_accept {
        name.to_string()
    } else {
        rmail_common::maildir::utf8_to_imap_utf7(name).unwrap_or_else(|_| name.to_string())
    };
    format!(
        "\"{}\"",
        wire_name.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

pub(crate) fn selected_mailbox_for_log(selected: &Option<SelectedMailbox>) -> &str {
    selected.as_ref().map(|s| s.name.as_str()).unwrap_or("-")
}

pub(crate) fn first_unseen(sel: &SelectedMailbox) -> u64 {
    sel.msgs
        .iter()
        .enumerate()
        .find(|(_, (_, _, flags, _))| !flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen")))
        .map(|(idx, _)| idx as u64 + 1)
        .unwrap_or(0)
}

pub(crate) fn format_internal_date(timestamp: i64, timezone_offset_minutes: i32) -> String {
    use chrono::TimeZone;

    let offset_seconds = timezone_offset_minutes.saturating_mul(60);
    let offset = chrono::FixedOffset::east_opt(offset_seconds)
        .unwrap_or_else(|| chrono::FixedOffset::east_opt(0).expect("zero offset"));
    offset
        .timestamp_opt(timestamp, 0)
        .single()
        .unwrap_or_else(|| offset.timestamp_opt(0, 0).single().expect("Unix epoch"))
        .format("%d-%b-%Y %H:%M:%S %z")
        .to_string()
}

pub(crate) fn fetch_inner_spec(spec: &str) -> &str {
    let trimmed = spec.trim();
    trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed)
}

fn space_before_field_list(section: &str) -> String {
    section
        .replace("HEADER.FIELDS.NOT(", "HEADER.FIELDS.NOT (")
        .replace("HEADER.FIELDS(", "HEADER.FIELDS (")
}

fn header_section_response_name(spec: &str) -> Option<String> {
    let inner = fetch_inner_spec(spec);
    let upper = inner.to_uppercase();
    let start = upper
        .find("BODY.PEEK[HEADER")
        .or_else(|| upper.find("BODY[HEADER"))?;
    let candidate = inner[start..].trim();
    let end = candidate.rfind(']')?;
    let mut section = candidate[..=end].to_string();
    if section.to_uppercase().starts_with("BODY.PEEK[") {
        section = format!("BODY[{}", &section["BODY.PEEK[".len()..]);
    }
    section = space_before_field_list(&section);
    if let Some((offset, _)) = partial_fetch_range(candidate) {
        section.push_str(&format!("<{offset}>"));
    }
    Some(section)
}

fn body_section_response_name(spec: &str) -> Option<String> {
    let inner = fetch_inner_spec(spec);
    let upper = inner.to_uppercase();
    let start = upper.find("BODY.PEEK[").or_else(|| upper.find("BODY["))?;
    if upper[start..].starts_with("BODY.PEEK[HEADER") || upper[start..].starts_with("BODY[HEADER") {
        return None;
    }
    let candidate = inner[start..].trim();
    let end = candidate.find(']')?;
    let section = &candidate[..=end];
    let mut name = if section.to_uppercase().starts_with("BODY.PEEK[") {
        format!("BODY[{}", &section["BODY.PEEK[".len()..])
    } else {
        section.to_string()
    };
    name = space_before_field_list(&name);
    if let Some((offset, _count)) = partial_fetch_range(candidate) {
        name.push_str(&format!("<{}>", offset));
    }
    Some(name)
}

fn binary_section_response_name(spec: &str) -> Option<String> {
    let upper = spec.to_ascii_uppercase();
    let start = if upper.starts_with("BINARY.PEEK[") {
        "BINARY.PEEK[".len()
    } else if upper.starts_with("BINARY[") {
        "BINARY[".len()
    } else {
        return None;
    };
    let end = spec[start..].find(']')? + start;
    let mut name = format!("BINARY[{}]", &spec[start..end]);
    if let Some((offset, _)) = partial_fetch_range(spec) {
        name.push_str(&format!("<{}>", offset));
    }
    Some(name)
}

fn partial_fetch_range(section: &str) -> Option<(usize, usize)> {
    let section = &section[section.rfind(']')?..];
    let start = section.find('<')?;
    let end = section[start + 1..].find('>')? + start + 1;
    let mut parts = section[start + 1..end].splitn(2, '.');
    let offset = parts.next()?.parse::<usize>().ok()?;
    let count = parts.next()?.parse::<usize>().ok()?;
    Some((offset, count))
}

pub(crate) fn body_after_header(data: &[u8]) -> &[u8] {
    split_header_body(data).1
}

fn apply_partial_range(data: &[u8], range: Option<(usize, usize)>) -> &[u8] {
    let Some((offset, count)) = range else {
        return data;
    };
    if offset >= data.len() {
        return &[];
    }
    let end = offset.saturating_add(count).min(data.len());
    &data[offset..end]
}

fn is_whole_message_literal(item: &str) -> bool {
    if item == "RFC822" {
        return true;
    }
    let upper = item.to_ascii_uppercase();
    let Some(open) = upper.find('[') else {
        return false;
    };
    let Some(close) = upper[open + 1..].find(']').map(|index| index + open + 1) else {
        return false;
    };
    (upper.starts_with("BODY[") || upper.starts_with("BODY.PEEK[")) && close == open + 1
}

fn is_top_level_text_literal(item: &str) -> bool {
    if item == "RFC822.TEXT" {
        return true;
    }
    let upper = item.to_ascii_uppercase();
    (upper.starts_with("BODY[TEXT]") || upper.starts_with("BODY.PEEK[TEXT]"))
        && !upper.contains("HEADER.FIELDS")
}

fn is_header_only_literal(item: &str) -> bool {
    item == "RFC822.HEADER"
        || item.to_ascii_uppercase().starts_with("BODY[HEADER")
        || item.to_ascii_uppercase().starts_with("BODY.PEEK[HEADER")
}

async fn stream_file_range<W: AsyncWrite + Unpin>(
    writer: &mut W,
    path: &Path,
    offset: u64,
    length: usize,
) -> std::io::Result<usize> {
    let file = tokio::task::spawn_blocking({
        let path = path.to_path_buf();
        move || open_message_file(&path)
    })
    .await??;
    let mut file = tokio::fs::File::from_std(file);
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut remaining = length;
    let mut buffer = vec![0_u8; FETCH_STREAM_CHUNK_BYTES.min(length.max(1))];
    let mut max_chunk = 0;
    while remaining != 0 {
        let chunk_len = remaining.min(buffer.len());
        file.read_exact(&mut buffer[..chunk_len]).await?;
        writer.write_all(&buffer[..chunk_len]).await?;
        max_chunk = max_chunk.max(chunk_len);
        remaining -= chunk_len;
    }
    Ok(max_chunk)
}

fn requested_header_fields(spec: &str) -> Option<(Vec<String>, bool)> {
    let upper = spec.to_uppercase();
    let (marker, exclude) = if upper.contains("HEADER.FIELDS.NOT") {
        ("HEADER.FIELDS.NOT", true)
    } else {
        ("HEADER.FIELDS", false)
    };
    let start = upper.find(marker)?;
    let after = spec[start + marker.len()..]
        .trim_start()
        .strip_prefix('(')?;
    let end = after.find(')')?;
    // A field name is an astring, so it may be quoted.
    let fields = after[..end]
        .split_whitespace()
        .map(|s| s.trim_matches('"').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    Some((fields, exclude))
}

/// The header block, or only the fields asked for: whole fields, byte for
/// byte, and the empty line that ends them.
fn extract_header_literal(data: &[u8], requested_fields: Option<(&[String], bool)>) -> Vec<u8> {
    let header = split_header_body(data).0;
    let Some((fields, exclude)) = requested_fields else {
        return header.to_vec();
    };
    let mut out = Vec::new();
    if !fields.is_empty() {
        for field in header_fields(header) {
            if fields.iter().any(|name| field.is(name)) != exclude {
                out.extend_from_slice(field.raw);
            }
        }
    }
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Read a message up to the empty line that ends its header, or until there
/// are more than `enough` bytes.
fn read_message_header(path: &Path, enough: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;

    let mut file = open_message_file(path)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        let searched = out.len();
        out.extend_from_slice(&buf[..n]);
        if let Some(end) = header_end_from(&out, searched) {
            out.truncate(end);
            return Ok(out);
        }
        if out.len() > enough {
            return Ok(out);
        }
    }
}

/// Append an IMAP `string`: quoted, or a literal when a quoted string cannot
/// hold the bytes (RFC 3501 section 4.3). NUL is not allowed in either.
fn push_string(out: &mut Vec<u8>, value: &[u8]) {
    if value.iter().all(|byte| matches!(byte, b'\t' | b' '..=b'~')) {
        out.push(b'"');
        for byte in value {
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(*byte);
        }
        out.push(b'"');
        return;
    }
    let length = value.iter().filter(|byte| **byte != 0).count();
    out.extend_from_slice(format!("{{{length}}}\r\n").as_bytes());
    out.extend(value.iter().copied().filter(|byte| *byte != 0));
}

/// Append an `nstring`: NIL when the message does not say, which is not the
/// same as an empty value.
fn push_nstring(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => push_string(out, value),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// Append the ENVELOPE form of an address list (RFC 3501 section 7.4.2):
/// `(name route mailbox host)`, with a NIL host marking a group's start and
/// a NIL mailbox its end.
fn push_address_list(out: &mut Vec<u8>, addresses: &[address_list::Entry]) {
    use address_list::Entry;

    if addresses.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for entry in addresses {
        let (name, route, mailbox, host) = match entry {
            Entry::Mailbox(mailbox) => (
                mailbox.name.as_deref(),
                mailbox.route.as_deref(),
                Some(mailbox.local.as_slice()),
                Some(mailbox.host.as_slice()),
            ),
            Entry::GroupStart(name) => (None, None, Some(name.as_slice()), None),
            Entry::GroupEnd => (None, None, None, None),
        };
        out.push(b'(');
        for (index, part) in [name, route, mailbox, host].into_iter().enumerate() {
            if index != 0 {
                out.push(b' ');
            }
            push_nstring(out, part);
        }
        out.push(b')');
    }
    out.push(b')');
}

/// Append the ENVELOPE of the message whose header block `header` starts
/// with. Values are unfolded and otherwise as sent: encoded words are the
/// client's to decode. What lies beyond [`MAX_PARSED_HEADER`] is left out.
fn push_envelope(out: &mut Vec<u8>, header: &[u8]) {
    let header = parsed_header(header);
    let addresses = |name: &str| {
        header_bytes(header, name)
            .map(|value| address_list::parse(&value))
            .unwrap_or_default()
    };
    out.push(b'(');
    for name in ["Date", "Subject"] {
        push_nstring(out, header_bytes(header, name).as_deref());
        out.push(b' ');
    }
    let from = addresses("From");
    push_address_list(out, &from);
    for name in ["Sender", "Reply-To"] {
        out.push(b' ');
        // Absent or empty, they default to From.
        let own = addresses(name);
        push_address_list(out, if own.is_empty() { &from } else { &own });
    }
    for name in ["To", "Cc", "Bcc"] {
        out.push(b' ');
        push_address_list(out, &addresses(name));
    }
    for name in ["In-Reply-To", "Message-ID"] {
        out.push(b' ');
        push_nstring(out, header_bytes(header, name).as_deref());
    }
    out.push(b')');
}

fn push_params(out: &mut Vec<u8>, params: &[(Vec<u8>, Vec<u8>)]) {
    if params.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    for (index, (name, value)) in params.iter().enumerate() {
        out.push(if index == 0 { b'(' } else { b' ' });
        push_string(out, &name.to_ascii_uppercase());
        out.push(b' ');
        push_string(out, value);
    }
    out.push(b')');
}

/// Append the extension data all parts end with: disposition, language and
/// location (RFC 3501 section 7.4.2), each after a space.
fn push_part_extensions(out: &mut Vec<u8>, header: &[u8]) {
    out.push(b' ');
    match header_bytes(header, "Content-Disposition") {
        Some(raw) => {
            let disposition = Structured::parse(&raw);
            out.push(b'(');
            push_string(out, &disposition.value.to_ascii_uppercase());
            out.push(b' ');
            push_params(out, &disposition.params);
            out.push(b')');
        }
        None => out.extend_from_slice(b"NIL"),
    }
    out.push(b' ');
    let languages = header_bytes(header, "Content-Language").unwrap_or_default();
    let mut languages = languages
        .split(|byte| *byte == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|language| !language.is_empty())
        .take(MAX_PARAMS)
        .peekable();
    if languages.peek().is_none() {
        out.extend_from_slice(b"NIL");
    } else {
        for (index, language) in languages.enumerate() {
            out.push(if index == 0 { b'(' } else { b' ' });
            push_string(out, language);
        }
        out.push(b')');
    }
    out.push(b' ');
    push_nstring(out, header_bytes(header, "Content-Location").as_deref());
}

fn body_line_count(body: &[u8]) -> usize {
    if body.is_empty() {
        0
    } else {
        body.iter().filter(|b| **b == b'\n').count().max(1)
    }
}

fn parse_body_section(section_name: &str) -> Option<String> {
    let start = section_name.find('[')?;
    let end = section_name[start + 1..].find(']')? + start + 1;
    Some(section_name[start + 1..end].trim().to_ascii_uppercase())
}

/// The octets of a `BODY[...]` item, exactly as stored.
fn mime_section<'a>(root: &MimeNode<'a>, literal_name: &str) -> &'a [u8] {
    parse_body_section(literal_name)
        .and_then(|section| root.section(&section))
        .unwrap_or_default()
}

fn decode_quoted_printable(input: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] != b'=' {
            output.push(input[index]);
            index += 1;
            continue;
        }
        if input.get(index + 1..index + 3) == Some(b"\r\n") {
            index += 3;
            continue;
        }
        if input.get(index + 1) == Some(&b'\n') {
            index += 2;
            continue;
        }
        let hex = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        output.push((hex(*input.get(index + 1)?)? << 4) | hex(*input.get(index + 2)?)?);
        index += 3;
    }
    Some(output)
}

/// No encoding has a name this long, so a longer one can be cut short.
const MAX_ENCODING_NAME: usize = 127;

/// The Content-Transfer-Encoding of a part, upper case.
fn transfer_encoding(part: &MimeNode<'_>) -> String {
    header_bytes(part.header, "Content-Transfer-Encoding")
        .map(|raw| {
            String::from_utf8_lossy(&Structured::parse(&raw).value)
                .trim()
                .chars()
                .take(MAX_ENCODING_NAME)
                .collect::<String>()
                .to_ascii_uppercase()
        })
        .filter(|encoding| !encoding.is_empty())
        .unwrap_or_else(|| "7BIT".to_string())
}

fn decode_transfer_encoding(part: &MimeNode<'_>) -> Option<Vec<u8>> {
    match transfer_encoding(part).as_str() {
        "7BIT" | "8BIT" | "BINARY" => Some(part.body.to_vec()),
        "BASE64" => {
            let compact = part
                .body
                .iter()
                .copied()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect::<Vec<_>>();
            BASE64_ENGINE.decode(compact).ok()
        }
        "QUOTED-PRINTABLE" => decode_quoted_printable(part.body),
        _ => None,
    }
}

fn preview_text_part<'t, 'a>(
    node: &'t MimeNode<'a>,
    wanted_subtype: &str,
) -> Option<&'t MimeNode<'a>> {
    if node.content.is("TEXT", wanted_subtype) {
        return Some(node);
    }
    node.children
        .iter()
        .find_map(|child| preview_text_part(child, wanted_subtype))
        .or_else(|| {
            node.embedded
                .as_deref()
                .and_then(|child| preview_text_part(child, wanted_subtype))
        })
}

fn strip_html_markup(input: &str) -> String {
    let input = rmail_common::mime::remove_unshown_html(input);
    let mut output = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                output.push(' ');
            }
            _ if !in_tag => output.push(ch),
            _ => {}
        }
    }
    output
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn generate_preview(root: &MimeNode<'_>) -> String {
    let (part, html) = preview_text_part(root, "PLAIN")
        .map(|part| (part, false))
        .or_else(|| preview_text_part(root, "HTML").map(|part| (part, true)))
        .unwrap_or((root, false));
    let decoded = decode_transfer_encoding(part).unwrap_or_default();
    let charset = part.content.param("charset").map(String::from_utf8_lossy);
    let text = decode_charset(&decoded, charset.as_deref());
    let text = if html { strip_html_markup(&text) } else { text };
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect()
}

fn generate_snippet(root: &MimeNode<'_>) -> String {
    generate_preview(root).chars().take(100).collect()
}

fn extract_binary_section(root: &MimeNode<'_>, item: &str) -> Option<Vec<u8>> {
    let section = parse_body_section(item)?;
    let path = if section.is_empty() {
        Vec::new()
    } else {
        section
            .split('.')
            .map(|segment| segment.parse::<usize>().ok())
            .collect::<Option<Vec<_>>>()?
    };
    decode_transfer_encoding(locate_mime_part(root, &path)?)
}

/// The length of a structure after which parts are only listed.
const MAX_DETAILED_STRUCTURE: usize = 2 * 1024 * 1024;

/// The header and parameters to describe a part from. Once `out` is as long
/// as [`MAX_DETAILED_STRUCTURE`] there are none, so every part of a message
/// is listed with its type and size however much its headers hold.
fn described<'n>(out: &[u8], node: &'n MimeNode<'_>) -> (&'n [u8], &'n [(Vec<u8>, Vec<u8>)]) {
    if out.len() > MAX_DETAILED_STRUCTURE {
        (&[], &[])
    } else {
        (parsed_header(node.header), &node.content.params)
    }
}

/// Append the `body` of a part (RFC 3501 section 7.4.2): BODYSTRUCTURE when
/// `extended`, else BODY, which has no extension data. The tree is at most
/// [`rmail_common::mime_section::MAX_DEPTH`] levels deep.
fn push_body(out: &mut Vec<u8>, node: &MimeNode<'_>, extended: bool) {
    out.push(b'(');
    if !node.children.is_empty() {
        for child in &node.children {
            push_body(out, child, extended);
        }
        out.push(b' ');
        push_string(out, node.content.subtype.as_bytes());
        if extended {
            let (header, params) = described(out, node);
            out.push(b' ');
            push_params(out, params);
            push_part_extensions(out, header);
        }
        out.push(b')');
        return;
    }
    let (header, params) = described(out, node);
    push_string(out, node.content.media.as_bytes());
    out.push(b' ');
    push_string(out, node.content.subtype.as_bytes());
    out.push(b' ');
    push_params(out, params);
    for name in ["Content-ID", "Content-Description"] {
        out.push(b' ');
        push_nstring(out, header_bytes(header, name).as_deref());
    }
    out.push(b' ');
    push_string(out, transfer_encoding(node).as_bytes());
    out.extend_from_slice(format!(" {}", node.body.len()).as_bytes());
    if let Some(message) = &node.embedded {
        out.push(b' ');
        push_envelope(out, described(out, message).0);
        out.push(b' ');
        push_body(out, message, extended);
    }
    if node.embedded.is_some() || node.content.media == "TEXT" {
        out.extend_from_slice(format!(" {}", body_line_count(node.body)).as_bytes());
    }
    if extended {
        out.push(b' ');
        let (header, _) = described(out, node);
        push_nstring(out, header_bytes(header, "Content-MD5").as_deref());
        push_part_extensions(out, header);
    }
    out.push(b')');
}

/// The start of a FETCH response up to its opening parenthesis: `* seq
/// FETCH (`, or `* uid UIDFETCH (` once UIDONLY is enabled (RFC 9586).
/// The THREADID (RFC 8474) of each email, when `requested` asks for it.
pub(crate) async fn thread_ids_for(
    mail_root: &str,
    selected: &SelectedMailbox,
    requested: &[String],
    email_ids: Vec<String>,
) -> HashMap<String, String> {
    if !requested.iter().any(|item| item == "THREADID") || email_ids.is_empty() {
        return HashMap::new();
    }
    let root = PathBuf::from(mail_root);
    let domain = selected.domain.clone();
    let local = selected.local.clone();
    tokio::task::spawn_blocking(move || {
        rmail_common::jmap::store::thread_ids(&root, &domain, &local, &email_ids)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default()
}

/// The ENVELOPE, BODY and BODYSTRUCTURE items of a FETCH response. Long
/// headers and many parts take a while, so this is not for a server task.
fn describe(data: &[u8], envelope: bool, structures: &[&str]) -> Vec<Vec<u8>> {
    let mut attrs = Vec::new();
    if envelope {
        let mut attr = b"ENVELOPE ".to_vec();
        push_envelope(&mut attr, data);
        attrs.push(attr);
    }
    if !structures.is_empty() {
        let tree = parse_mime_tree(data);
        for name in structures {
            let mut attr = format!("{name} ").into_bytes();
            push_body(&mut attr, &tree, *name == "BODYSTRUCTURE");
            attrs.push(attr);
        }
    }
    attrs
}

pub(crate) fn fetch_response_prefix(seq: usize, uid: u64, uidonly: bool) -> String {
    if uidonly {
        format!("* {uid} UIDFETCH (")
    } else {
        format!("* {seq} FETCH (")
    }
}

pub(crate) async fn write_fetch_response(
    reader: &mut BufReader<Box<dyn AsyncStream + Send + 'static>>,
    seq: usize,
    uid: u64,
    flags: &[String],
    modseq: u64,
    internal_date: (i64, i32),
    save_date: i64,
    email_id: &str,
    thread_id: Option<&str>,
    path: PathBuf,
    requested: &[String],
    _raw_spec: &str,
    force_uid: bool,
    uidonly: bool,
) -> Result<()> {
    // RFC 9586 §3.3: a UIDFETCH response starts with the UID, so the UID
    // item is only included when asked for.
    let include_uid = (force_uid && !uidonly) || requested.iter().any(|i| i == "UID");
    let include_flags = requested.iter().any(|i| i == "FLAGS");
    let include_modseq = requested.iter().any(|i| i == "MODSEQ");
    let include_size = requested.iter().any(|i| i == "RFC822.SIZE");
    let include_internaldate = requested.iter().any(|i| i == "INTERNALDATE");
    let include_savedate = requested.iter().any(|i| i == "SAVEDATE");
    let include_emailid = requested.iter().any(|i| i == "EMAILID");
    let include_threadid = requested.iter().any(|i| i == "THREADID");
    let literal_items = requested
        .iter()
        .filter(|item| {
            matches!(item.as_str(), "RFC822" | "RFC822.HEADER" | "RFC822.TEXT")
                || item.starts_with("PREVIEW")
                || item.starts_with("SNIPPET")
                || item.starts_with("BODY[")
                || item.starts_with("BODY.PEEK[")
                || item.starts_with("BINARY[")
                || item.starts_with("BINARY.PEEK[")
        })
        .collect::<Vec<_>>();
    let binary_size_items = requested
        .iter()
        .filter(|item| item.starts_with("BINARY.SIZE["))
        .collect::<Vec<_>>();
    let include_envelope = requested.iter().any(|i| i == "ENVELOPE");
    // BODY without a section is the structure without its extension data.
    let structure_items = ["BODY", "BODYSTRUCTURE"]
        .into_iter()
        .filter(|name| requested.iter().any(|item| item == name))
        .collect::<Vec<_>>();
    let has_whole_message_literal = literal_items
        .iter()
        .any(|item| is_whole_message_literal(item));
    let has_parsed_literal = literal_items.iter().any(|item| {
        !is_whole_message_literal(item)
            && !is_top_level_text_literal(item)
            && !is_header_only_literal(item)
    });
    let needs_whole_header = literal_items
        .iter()
        .any(|item| is_top_level_text_literal(item) || is_header_only_literal(item));
    let needs_tree = has_parsed_literal || !binary_size_items.is_empty();
    let internal_date =
        include_internaldate.then(|| format_internal_date(internal_date.0, internal_date.1));
    let metadata_len = if include_size
        || has_whole_message_literal
        || literal_items
            .iter()
            .any(|item| is_top_level_text_literal(item))
    {
        Some(
            tokio::task::spawn_blocking({
                let path = path.clone();
                move || Ok::<_, std::io::Error>(open_message_file(&path)?.metadata()?.len() as usize)
            })
            .await??,
        )
    } else {
        None
    };
    let needs_whole_message = needs_tree || !structure_items.is_empty();
    let (data, descriptions) = if needs_whole_message || needs_whole_header || include_envelope {
        tokio::task::spawn_blocking({
            let path = path.clone();
            move || -> std::io::Result<_> {
                let data = if needs_whole_message {
                    read_message_file(&path)?
                } else if needs_whole_header {
                    read_message_header(&path, usize::MAX)?
                } else {
                    read_message_header(&path, MAX_PARSED_HEADER)?
                };
                let descriptions = describe(&data, include_envelope, &structure_items);
                Ok((data, descriptions))
            }
        })
        .await??
    } else {
        (Vec::new(), Vec::new())
    };
    let tree = parse_mime_tree(if needs_tree { &data } else { &[] });

    let mut attrs: Vec<String> = Vec::new();
    if include_flags {
        attrs.push(format!("FLAGS ({})", flags.join(" ")));
    }
    if include_uid {
        attrs.push(format!("UID {}", uid));
    }
    if include_modseq {
        attrs.push(format!("MODSEQ ({})", modseq));
    }
    if include_size {
        attrs.push(format!("RFC822.SIZE {}", metadata_len.unwrap_or(0)));
    }
    if include_internaldate {
        attrs.push(format!(
            "INTERNALDATE \"{}\"",
            internal_date.unwrap_or_default()
        ));
    }
    if include_savedate {
        attrs.push(format!(
            "SAVEDATE \"{}\"",
            format_internal_date(save_date, 0)
        ));
    }
    if include_emailid {
        attrs.push(format!("EMAILID ({email_id})"));
    }
    if include_threadid {
        // RFC 8474 §5.2: the JMAP thread, or NIL when it is not known.
        match thread_id {
            Some(thread_id) => attrs.push(format!("THREADID ({thread_id})")),
            None => attrs.push("THREADID NIL".to_string()),
        }
    }
    for item in binary_size_items {
        match extract_binary_section(&tree, item) {
            Some(decoded) => attrs.push(format!("{} {}", item, decoded.len())),
            None => attrs.push(format!("{} NIL", item)),
        }
    }
    // Header text goes out as it is stored, so these are bytes.
    let mut attrs = attrs
        .into_iter()
        .map(String::into_bytes)
        .collect::<Vec<_>>();
    attrs.extend(descriptions);

    let w = reader.get_mut();
    let mut prefix = fetch_response_prefix(seq, uid, uidonly).into_bytes();
    prefix.extend(attrs.join(&b' '));
    if literal_items.is_empty() {
        prefix.extend_from_slice(b")\r\n");
        w.write_all(&prefix).await?;
        w.flush().await?;
        return Ok(());
    }
    if !attrs.is_empty() {
        prefix.push(b' ');
    }
    w.write_all(&prefix).await?;
    for (index, item) in literal_items.iter().enumerate() {
        if index != 0 {
            w.write_all(b" ").await?;
        }
        let response_name = if item.starts_with("BINARY.PEEK[") {
            binary_section_response_name(item).unwrap_or_else(|| (*item).clone())
        } else if item.starts_with("BINARY[") {
            binary_section_response_name(item).unwrap_or_else(|| (*item).clone())
        } else if item.starts_with("BODY[HEADER") || item.starts_with("BODY.PEEK[HEADER") {
            header_section_response_name(item).unwrap_or_else(|| (*item).clone())
        } else if item.starts_with("BODY[") || item.starts_with("BODY.PEEK[") {
            body_section_response_name(item).unwrap_or_else(|| (*item).clone())
        } else if item.starts_with("PREVIEW") {
            "PREVIEW".to_string()
        } else if item.starts_with("SNIPPET") {
            "SNIPPET".to_string()
        } else {
            (*item).clone()
        };
        let partial = partial_fetch_range(fetch_inner_spec(item));
        if item.starts_with("SNIPPET") {
            let snippet = generate_snippet(&tree);
            w.write_all(format!("SNIPPET (FUZZY {{{}}}\r\n", snippet.len()).as_bytes())
                .await?;
            w.write_all(snippet.as_bytes()).await?;
            w.write_all(b")").await?;
            continue;
        }
        if is_whole_message_literal(item) {
            let file_len = metadata_len.unwrap_or(0);
            let (offset, literal_len) = match partial {
                Some((offset, count)) if offset < file_len => {
                    (offset, count.min(file_len - offset))
                }
                Some((offset, _)) => (offset, 0),
                None => (0, file_len),
            };
            w.write_all(format!("{} {{{}}}\r\n", response_name, literal_len).as_bytes())
                .await?;
            stream_file_range(w, &path, offset as u64, literal_len).await?;
            continue;
        }
        if is_top_level_text_literal(item) {
            let file_len = metadata_len.unwrap_or(0);
            let body_offset = split_header_body(&data).0.len().min(file_len);
            let body_len = file_len.saturating_sub(body_offset);
            let (relative_offset, literal_len) = match partial {
                Some((offset, count)) if offset < body_len => {
                    (offset, count.min(body_len - offset))
                }
                Some((offset, _)) => (offset.min(body_len), 0),
                None => (0, body_len),
            };
            w.write_all(format!("{} {{{}}}\r\n", response_name, literal_len).as_bytes())
                .await?;
            stream_file_range(
                w,
                &path,
                (body_offset + relative_offset) as u64,
                literal_len,
            )
            .await?;
            continue;
        }
        let literal = if item.starts_with("PREVIEW") {
            Some(generate_preview(&tree).into_bytes())
        } else if item.starts_with("BINARY[") || item.starts_with("BINARY.PEEK[") {
            extract_binary_section(&tree, item)
                .map(|decoded| apply_partial_range(&decoded, partial).to_vec())
        } else if *item == "RFC822.HEADER" {
            Some(extract_header_literal(&data, None))
        } else if item.starts_with("BODY[HEADER") || item.starts_with("BODY.PEEK[HEADER") {
            let fields = requested_header_fields(item);
            let header = extract_header_literal(
                &data,
                fields
                    .as_ref()
                    .map(|(fields, exclude)| (fields.as_slice(), *exclude)),
            );
            Some(apply_partial_range(&header, partial).to_vec())
        } else {
            let section = mime_section(&tree, &response_name);
            match requested_header_fields(item) {
                // HEADER.FIELDS of a message inside this one.
                Some((fields, exclude)) if !section.is_empty() => {
                    let header = extract_header_literal(section, Some((&fields, exclude)));
                    Some(apply_partial_range(&header, partial).to_vec())
                }
                _ => Some(apply_partial_range(section, partial).to_vec()),
            }
        };
        let Some(literal) = literal else {
            w.write_all(format!("{} NIL", response_name).as_bytes())
                .await?;
            continue;
        };
        let marker = if item.starts_with("BINARY[") || item.starts_with("BINARY.PEEK[") {
            "~"
        } else {
            ""
        };
        w.write_all(format!("{} {}{{{}}}\r\n", response_name, marker, literal.len()).as_bytes())
            .await?;
        w.write_all(&literal).await?;
    }
    // A literal's octets are followed immediately by the next FETCH token.
    // Adding CRLF here creates an untagged blank response line, which strict
    // clients treat as malformed and commonly answer by closing the socket.
    w.write_all(b")\r\n").await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        FETCH_STREAM_CHUNK_BYTES, MAX_PARSED_HEADER, extract_header_literal,
        is_header_only_literal, is_top_level_text_literal, is_whole_message_literal,
        parse_mime_tree, push_body, push_envelope, read_message_header, stream_file_range,
        write_fetch_response,
    };
    use tokio::io::{AsyncReadExt, BufReader};

    fn extract_mime_section(data: &[u8], item: &str) -> Vec<u8> {
        super::mime_section(&parse_mime_tree(data), item).to_vec()
    }

    fn extract_binary_section(data: &[u8], item: &str) -> Option<Vec<u8>> {
        super::extract_binary_section(&parse_mime_tree(data), item)
    }

    fn generate_preview(data: &[u8]) -> String {
        super::generate_preview(&parse_mime_tree(data))
    }

    fn structure_bytes(data: &[u8], extended: bool) -> Vec<u8> {
        let mut out = Vec::new();
        push_body(&mut out, &parse_mime_tree(data), extended);
        out
    }

    fn structure(data: &[u8], extended: bool) -> String {
        String::from_utf8(structure_bytes(data, extended)).unwrap()
    }

    fn envelope(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_envelope(&mut out, data);
        out
    }

    const EMBEDDED_MESSAGE: &[u8] = b"From: outer@example.test\r\n\
Content-Type: multipart/mixed; boundary=outer\r\n\r\n\
--outer\r\nContent-Type: text/plain\r\n\r\nfirst\r\n\
--outer\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=forwarded.eml\r\n\r\n\
From: inner@example.test\r\nTo: recipient@example.test\r\nSubject: forwarded\r\n\
Content-Type: multipart/alternative; boundary=inner\r\n\r\n\
--inner\r\nContent-Type: text/plain\r\n\r\ninner plain\r\n\
--inner\r\nContent-Type: text/html\r\n\r\n<p>inner html</p>\r\n\
--inner--\r\n--outer--\r\n";

    #[test]
    fn message_rfc822_sections_distinguish_outer_mime_and_embedded_message() {
        let mime = extract_mime_section(EMBEDDED_MESSAGE, "BODY[2.MIME]");
        assert!(String::from_utf8_lossy(&mime).contains("Content-Type: message/rfc822"));
        assert!(!String::from_utf8_lossy(&mime).contains("Subject: forwarded"));

        let header = extract_mime_section(EMBEDDED_MESSAGE, "BODY[2.HEADER]");
        assert!(String::from_utf8_lossy(&header).contains("Subject: forwarded"));
        assert!(!String::from_utf8_lossy(&header).contains("inner plain"));

        let text = extract_mime_section(EMBEDDED_MESSAGE, "BODY[2.TEXT]");
        assert!(String::from_utf8_lossy(&text).contains("--inner"));
        assert!(!String::from_utf8_lossy(&text).contains("Subject: forwarded"));

        assert_eq!(
            extract_mime_section(EMBEDDED_MESSAGE, "BODY[2.1]"),
            b"inner plain"
        );
        assert_eq!(
            extract_mime_section(EMBEDDED_MESSAGE, "BODY[2.2]"),
            b"<p>inner html</p>"
        );
    }

    #[test]
    fn message_rfc822_bodystructure_contains_envelope_child_and_line_count() {
        let structure = structure(EMBEDDED_MESSAGE, true);
        assert!(structure.contains("\"MESSAGE\" \"RFC822\""));
        assert!(structure.contains("\"forwarded\""));
        assert!(structure.contains("\"ALTERNATIVE\""));
        assert!(structure.contains("\"ATTACHMENT\" (\"FILENAME\" \"forwarded.eml\")"));
    }

    #[test]
    fn binary_sections_decode_transfer_encodings_and_reject_malformed_data() {
        let message = b"Content-Type: multipart/mixed; boundary=x\r\n\r\n\
--x\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8Ad29ybGQ=\r\n\
--x\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nline=20one=0Asoft=\r\nbreak\r\n\
--x\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%\r\n--x--\r\n";
        assert_eq!(
            extract_binary_section(message, "BINARY[1]"),
            Some(b"hello\0world".to_vec())
        );
        assert_eq!(
            extract_binary_section(message, "BINARY.SIZE[1]").map(|decoded| decoded.len()),
            Some(11)
        );
        assert_eq!(
            extract_binary_section(message, "BINARY[2]"),
            Some(b"line one\nsoftbreak".to_vec())
        );
        assert_eq!(extract_binary_section(message, "BINARY[3]"), None);
        assert_eq!(extract_binary_section(message, "BINARY[0]"), None);
    }

    #[test]
    fn only_complete_message_fetch_items_use_direct_streaming() {
        assert!(is_whole_message_literal("RFC822"));
        assert!(is_whole_message_literal("BODY[]"));
        assert!(is_whole_message_literal("BODY.PEEK[]<123.456>"));
        assert!(!is_whole_message_literal("RFC822.HEADER"));
        assert!(!is_whole_message_literal("BODY[TEXT]"));
        assert!(!is_whole_message_literal("BODY[1]"));
        assert!(!is_whole_message_literal("BINARY[]"));
        assert!(is_top_level_text_literal("RFC822.TEXT"));
        assert!(is_top_level_text_literal("BODY.PEEK[TEXT]<123.456>"));
        assert!(!is_top_level_text_literal("BODY[1.TEXT]"));
        assert!(is_header_only_literal("RFC822.HEADER"));
        assert!(is_header_only_literal("BODY[HEADER.FIELDS (FROM)]"));
    }

    #[test]
    fn preview_prefers_plain_text_decodes_and_limits_characters() {
        let message = b"Content-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello=20  world\r\n--x\r\nContent-Type: text/html\r\n\r\n<b>ignored</b>\r\n--x--\r\n";
        assert_eq!(generate_preview(message), "Hello world");

        let long = format!("Content-Type: text/plain\r\n\r\n{}", "å".repeat(300));
        let preview = generate_preview(long.as_bytes());
        assert_eq!(preview.chars().count(), 200);
        assert!(std::str::from_utf8(preview.as_bytes()).is_ok());
    }

    #[test]
    fn an_envelope_has_the_last_of_repeated_fields() {
        let envelope =
            envelope(b"Subject: one\r\nFrom: a@x.test\r\nSubject: two\r\nFrom: b@x.test\r\n\r\n");
        assert_eq!(
            String::from_utf8(envelope).unwrap(),
            "(NIL \"two\" ((NIL NIL \"b\" \"x.test\")) ((NIL NIL \"b\" \"x.test\")) \
             ((NIL NIL \"b\" \"x.test\")) NIL NIL NIL NIL NIL)"
        );
    }

    #[test]
    fn envelopes_hold_whole_values_and_split_addresses_outside_quotes() {
        assert_eq!(
            String::from_utf8(envelope(
                b"Date: Tue, 1 Dec 2026 10:00:00 +0000\r\n\
Subject: a subject that is\r\n folded \"twice\"\r\n\tand quoted\r\n\
From: \"Doe, John\" <john@example.org>\r\n\
Sender:\r\n\
To: Team: a@x.test, \"B \\\"Bee\\\"\" <b@x.test>;,\r\n =?utf-8?Q?J=C3=B8rgen?= <j@x.test>\r\n\
Cc: undisclosed-recipients:;\r\n\
Message-ID:\r\n <id@example.org>\r\n\r\nSubject: body\r\n"
            ))
            .unwrap(),
            "(\"Tue, 1 Dec 2026 10:00:00 +0000\" \
             \"a subject that is folded \\\"twice\\\"\tand quoted\" \
             ((\"Doe, John\" NIL \"john\" \"example.org\")) \
             ((\"Doe, John\" NIL \"john\" \"example.org\")) \
             ((\"Doe, John\" NIL \"john\" \"example.org\")) \
             ((NIL NIL \"Team\" NIL)(NIL NIL \"a\" \"x.test\")\
             (\"B \\\"Bee\\\"\" NIL \"b\" \"x.test\")(NIL NIL NIL NIL)\
             (\"=?utf-8?Q?J=C3=B8rgen?=\" NIL \"j\" \"x.test\")) \
             ((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL)) \
             NIL NIL \"<id@example.org>\")"
        );
        assert_eq!(
            envelope(b"\r\nno header"),
            b"(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)"
        );
    }

    #[test]
    fn header_text_a_quoted_string_cannot_hold_is_a_literal() {
        let envelope = envelope(b"Subject: caf\xe9\x00!\r\nFrom: J\xf8 <j@x.test>\r\n\r\n");
        assert!(
            envelope.starts_with(b"(NIL {5}\r\ncaf\xe9! ((\x7b2}\r\nJ\xf8 NIL \"j\" \"x.test\"))"),
            "{:?}",
            String::from_utf8_lossy(&envelope)
        );
    }

    #[test]
    fn folded_and_commented_content_types_describe_the_real_structure() {
        let message = b"Content-Type: multipart/alternative;\r\n boundary=\"b 1\"\r\n\r\n\
preamble\r\n--b 1\r\nContent-Type: Text/Plain (a comment);\r\n\tcharset=iso-8859-1;\r\n name=\"a;\\\"b\\\".txt\"\r\n\
Content-Transfer-Encoding: 8bit\r\nContent-Language: da, en\r\nContent-Location: x/y\r\n\r\nk\xf8d\r\n\
--b 1\r\n\r\nno header\r\n--b 1--\r\nepilogue";
        assert_eq!(
            structure(message, false),
            "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"iso-8859-1\" \"NAME\" \"a;\\\"b\\\".txt\") \
             NIL NIL \"8BIT\" 3 1)(\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 9 1) \"ALTERNATIVE\")"
        );
        assert_eq!(
            structure(message, true),
            "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"iso-8859-1\" \"NAME\" \"a;\\\"b\\\".txt\") \
             NIL NIL \"8BIT\" 3 1 NIL NIL (\"da\" \"en\") \"x/y\")\
             (\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 9 1 NIL NIL NIL NIL) \
             \"ALTERNATIVE\" (\"BOUNDARY\" \"b 1\") NIL NIL NIL)"
        );
        assert_eq!(extract_mime_section(message, "BODY[1]"), b"k\xf8d");
        assert_eq!(generate_preview(message), "k\u{f8}d");
    }

    #[test]
    fn structures_of_deeply_nested_mail_end_in_a_leaf() {
        let mut message = b"Content-Type: message/rfc822\r\n\r\n".repeat(20_000);
        message.extend_from_slice(b"Subject: innermost\r\n\r\nbody\r\n");
        // The stack a server task has.
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let structure = structure(&message, true);
                assert!(structure.contains("\"APPLICATION\" \"OCTET-STREAM\""));
                assert_eq!(
                    structure.matches('(').count(),
                    structure.matches(')').count()
                );
                assert!(structure.len() < 10_000);
                generate_preview(&message);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn requested_header_fields_are_returned_byte_for_byte() {
        let message =
            b"Subject: a\xff\r\n folded\r\nnot a field\r\nX-One: 1\r\nsubject: b\r\n\r\nbody";
        let fields = ["SUBJECT".to_string()];
        assert_eq!(
            extract_header_literal(message, Some((&fields, false))),
            b"Subject: a\xff\r\n folded\r\nsubject: b\r\n\r\n"
        );
        assert_eq!(
            extract_header_literal(message, Some((&fields, true))),
            b"X-One: 1\r\n\r\n"
        );
        assert_eq!(
            extract_header_literal(b"Subject: x\nTo: y\n\nbody", Some((&fields, false))),
            b"Subject: x\n\r\n"
        );
        assert_eq!(
            extract_header_literal(b"Subject: x\n\nbody\r\n\r\nmore", None),
            b"Subject: x\n\n"
        );
    }

    #[test]
    fn long_headers_are_read_to_their_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        // The empty line falls on every offset around a read boundary.
        for padding in 300_000..300_004 {
            let header = format!("X: {}\r\nSubject: late\r\n\r\n", "x".repeat(padding));
            std::fs::write(&path, format!("{header}body\n\nmore")).unwrap();
            assert_eq!(
                read_message_header(&path, usize::MAX).unwrap(),
                header.as_bytes()
            );
        }
    }

    /// The number of items in an IMAP parenthesized list, checked for form.
    fn list_items(list: &[u8]) -> usize {
        let (mut depth, mut items, mut position) = (0usize, 0, 0);
        while position < list.len() {
            let start = position;
            match list[position] {
                b'"' => {
                    position += 1;
                    while list[position] != b'"' {
                        position += if list[position] == b'\\' { 2 } else { 1 };
                    }
                    position += 1;
                }
                b'{' => {
                    let end = list[start..].iter().position(|byte| *byte == b'}').unwrap() + start;
                    let length = std::str::from_utf8(&list[start + 1..end]).unwrap();
                    assert_eq!(&list[end + 1..end + 3], b"\r\n");
                    position = end + 3 + length.parse::<usize>().unwrap();
                }
                b'(' => {
                    depth += 1;
                    position += 1;
                    items += usize::from(depth == 2);
                    continue;
                }
                b')' => {
                    depth = depth.checked_sub(1).expect("balanced");
                    position += 1;
                    assert!(depth != 0 || position == list.len(), "one list");
                    continue;
                }
                b' ' => {
                    position += 1;
                    continue;
                }
                _ => {
                    while !matches!(list[position], b' ' | b'(' | b')') {
                        position += 1;
                    }
                }
            }
            items += usize::from(depth == 1);
        }
        assert_eq!(depth, 0, "balanced");
        items
    }

    #[test]
    fn an_envelope_stays_small_whatever_the_header_holds() {
        for entry in ["a,", "g:;", "\u{e9},", "(\"\")a@b,", "<a@b>,", "\"\\\"\","] {
            for fold in ["", "\r\n "] {
                let list = format!("{entry}{fold}").repeat(3_000_000 / (entry.len() + fold.len()));
                let message = format!("Subject: first\r\nFrom: {list}\r\nTo: {list}\r\n\r\nbody");
                let envelope = envelope(message.as_bytes());
                assert!(
                    envelope.len() < 8 * MAX_PARSED_HEADER,
                    "{entry:?}: {}",
                    envelope.len()
                );
                assert_eq!(list_items(&envelope), 10, "{entry:?}");
                assert!(envelope.starts_with(b"(NIL \"first\" "));
            }
        }
        // An ordinary long list is complete.
        let list = "Some Body <some.body@example.test>,\r\n ".repeat(2_000);
        let message = format!("From: a@b.test\r\nTo: {list}\r\n\r\n");
        let envelope = String::from_utf8(envelope(message.as_bytes())).unwrap();
        assert_eq!(envelope.matches("\"some.body\"").count(), 2_000);
    }

    #[test]
    fn a_structure_stays_small_whatever_the_headers_hold() {
        let limit = super::MAX_DETAILED_STRUCTURE + 8 * MAX_PARSED_HEADER;
        let params = "; \r\n a=\u{e9}".repeat(300_000);
        let languages = "x,".repeat(1_000_000);
        for header in [
            format!("Content-Type: image/png{params}"),
            format!("Content-Type: image/png\r\nContent-Disposition: inline{params}"),
            format!("Content-Type: image/png\r\nContent-Language: {languages}"),
            format!("Content-Type: image/{languages}"),
            format!("Content-Type: image/png\r\nContent-Transfer-Encoding: {languages}"),
        ] {
            let message = format!("{header}\r\n\r\nbody");
            let structure = structure_bytes(message.as_bytes(), true);
            assert!(
                structure.len() < 2 * MAX_PARSED_HEADER,
                "{}",
                structure.len()
            );
            assert!(list_items(&structure) >= 11);
        }

        // Many parts and messages, each with a header of its own.
        let from = "a,".repeat(4_000);
        let part = format!(
            "--b\r\nContent-Type: message/rfc822{}\r\n\r\nFrom: {from}\r\n\r\nx\r\n",
            "; a=b".repeat(50)
        );
        let message = format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
            part.repeat(1_000)
        );
        for extended in [false, true] {
            let structure = structure_bytes(message.as_bytes(), extended);
            assert!(structure.len() < limit, "{}", structure.len());
            // Every part is listed, the last ones without their details.
            let after = if extended { 5 } else { 1 };
            assert_eq!(list_items(&structure), 1_000 + after);
        }
    }

    #[test]
    fn an_envelope_alone_reads_only_the_header_it_uses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        let header = format!(
            "Subject: first\r\n{}Date: late\r\n\r\n",
            "X: y\r\n".repeat(500_000)
        );
        std::fs::write(&path, format!("{header}body")).unwrap();
        let read = read_message_header(&path, MAX_PARSED_HEADER).unwrap();
        assert!(read.len() < 2 * MAX_PARSED_HEADER);
        // The same as from the whole message.
        assert_eq!(
            envelope(&read),
            envelope(format!("{header}body").as_bytes())
        );
        assert!(envelope(&read).starts_with(b"(NIL \"first\" "));
    }

    #[test]
    fn stripping_html_takes_linear_time() {
        let blocks = "<style></style>".repeat(200_000);
        let message = format!("Content-Type: text/html\r\n\r\n{blocks}<p>shown</p>");
        let started = std::time::Instant::now();
        assert_eq!(generate_preview(message.as_bytes()), "shown");
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
        assert_eq!(
            generate_preview(b"Content-Type: text/html\r\n\r\na<STYLE>x</Style>b<script>c"),
            "ab"
        );
    }

    #[test]
    fn preview_strips_html_when_plain_text_is_unavailable() {
        let message = b"Content-Type: text/html\r\n\r\n<head><style>secret css</style></head><p>Hello &amp; <strong>world</strong></p><script>secret script</script>";
        assert_eq!(generate_preview(message), "Hello & world");
    }

    #[test]
    fn legacy_fuzzy_snippet_uses_the_draft_character_limit() {
        let message = format!("Content-Type: text/plain\r\n\r\n{}", "å".repeat(150));
        let snippet = super::generate_snippet(&parse_mime_tree(message.as_bytes()));
        assert_eq!(snippet.chars().count(), 100);
        assert!(std::str::from_utf8(snippet.as_bytes()).is_ok());
    }

    #[tokio::test]
    async fn preview_fetch_uses_unmodified_attribute_name_for_lazy_requests() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        tokio::fs::write(&path, b"Content-Type: text/plain\r\n\r\nHello preview")
            .await
            .unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let stream: Box<dyn crate::AsyncStream + Send + 'static> =
            Box::new(crate::transport::SwitchableStream::new(Box::new(server)));
        let mut reader = BufReader::new(stream);

        write_fetch_response(
            &mut reader,
            1,
            9,
            &[],
            1,
            (0, 0),
            0,
            "",
            None,
            path,
            &["PREVIEW (LAZY)".to_string(), "UID".to_string()],
            "(PREVIEW (LAZY) UID)",
            false,
            false,
        )
        .await
        .unwrap();
        drop(reader);

        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert_eq!(
            response,
            "* 1 FETCH (UID 9 PREVIEW {13}\r\nHello preview)\r\n"
        );
    }

    #[tokio::test]
    async fn legacy_snippet_fetch_returns_the_selected_fuzzy_algorithm() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("message.eml");
        tokio::fs::write(&path, b"Content-Type: text/plain\r\n\r\nHello snippet")
            .await
            .unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let stream: Box<dyn crate::AsyncStream + Send + 'static> =
            Box::new(crate::transport::SwitchableStream::new(Box::new(server)));
        let mut reader = BufReader::new(stream);

        write_fetch_response(
            &mut reader,
            2,
            10,
            &[],
            1,
            (0, 0),
            0,
            "",
            None,
            path,
            &["SNIPPET (LAZY=FUZZY)".to_string(), "UID".to_string()],
            "(SNIPPET (LAZY=FUZZY) UID)",
            false,
            false,
        )
        .await
        .unwrap();
        drop(reader);

        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert_eq!(
            response,
            "* 2 FETCH (UID 10 SNIPPET (FUZZY {13}\r\nHello snippet))\r\n"
        );
    }

    #[tokio::test]
    async fn file_ranges_stream_byte_exactly_in_bounded_chunks() {
        let td = tempfile::tempdir().unwrap();
        let source = td.path().join("source");
        let output = td.path().join("output");
        let data = (0..(2 * 1024 * 1024 + 97))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        tokio::fs::write(&source, &data).await.unwrap();
        let mut writer = tokio::fs::File::create(&output).await.unwrap();
        let offset = 37_123;
        let length = 1024 * 1024 + 19;

        let max_chunk = stream_file_range(&mut writer, &source, offset as u64, length)
            .await
            .unwrap();
        writer.sync_all().await.unwrap();

        assert_eq!(max_chunk, FETCH_STREAM_CHUNK_BYTES);
        assert_eq!(
            tokio::fs::read(output).await.unwrap(),
            data[offset..offset + length]
        );
    }

    /// Another program marked the message as seen by moving its file, which
    /// this session's list of messages does not show yet.
    #[tokio::test]
    async fn a_file_moved_from_new_to_cur_is_still_read() {
        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(td.path().join("new")).unwrap();
        std::fs::create_dir_all(td.path().join("cur")).unwrap();
        std::fs::write(td.path().join("cur/1"), "A: b\r\n\r\nbody").unwrap();
        let listed = td.path().join("new/1");
        assert_eq!(
            read_message_header(&listed, usize::MAX).unwrap(),
            b"A: b\r\n\r\n"
        );
        let mut out = Vec::new();
        stream_file_range(&mut out, &listed, 8, 4).await.unwrap();
        assert_eq!(out, b"body");
        // Gone from both.
        std::fs::remove_file(td.path().join("cur/1")).unwrap();
        let error = read_message_header(&listed, usize::MAX).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
}
