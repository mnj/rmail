//! Notes: messages in the account's `Notes` folder, in the form Apple
//! Notes uses over IMAP (`X-Uniform-Type-Identifier: com.apple.mail-note`,
//! an HTML body whose first line is the title). iPhone and Mac Notes sync
//! them as an IMAP account's notes; webmail and ActiveSync phones show the
//! same notes.
//!
//! - A note keeps its `X-Universally-Unique-Identifier` across edits, while
//!   each edit replaces the message (a new UID), as Apple Notes does. Notes
//!   from elsewhere without one are known by their UID.
//! - Webmail and phones edit notes as plain text; formatting a note had
//!   (bold, lists, checklists) does not survive an edit there. Its pictures
//!   and files do, after the text.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use anyhow::Result;
use rmail_common::{imap_state, mime};
use serde::Serialize;

/// The folder notes live in (Apple Notes' name for it).
pub(crate) const FOLDER: &str = "Notes";
/// The longest note accepted, in characters.
pub(crate) const MAX_TEXT: usize = 100_000;

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    /// Stable across edits.
    pub id: String,
    pub title: String,
    pub text: String,
    /// Unix seconds.
    pub created: i64,
    pub modified: i64,
    /// The message's UID now (changes with every edit).
    #[serde(skip)]
    pub uid: u64,
    /// The folder it is in: `Notes` or one of Apple Notes' subfolders.
    #[serde(skip)]
    pub folder: String,
}

impl Note {
    /// What changes with every edit: the message holding it.
    pub(crate) fn version(&self) -> String {
        format!("{}:{}", self.folder, self.uid)
    }
}

/// Whether `name` is the notes folder or one of its subfolders (Apple
/// Notes' folders), shown as notes, not mail.
pub(crate) fn is_notes_folder(name: &str) -> bool {
    let top = name.split('/').next().unwrap_or_default();
    top.eq_ignore_ascii_case(FOLDER)
}

fn header(raw: &[u8], name: &str) -> Option<String> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]).replace("\r\n", "\n");
    let unfolded = head.replace("\n ", " ").replace("\n\t", " ");
    let prefix = format!("{}:", name.to_ascii_lowercase());
    unfolded.lines().find_map(|line| {
        line.get(..prefix.len())
            .filter(|start| start.eq_ignore_ascii_case(&prefix))
            .map(|_| line[prefix.len()..].trim().to_string())
    })
}

/// A note's HTML as text: blocks and breaks become lines.
fn html_text(html: &str) -> String {
    let mut out = String::new();
    let mut tag = String::new();
    let mut in_tag = false;
    let lower = html.to_ascii_lowercase();
    let body = lower
        .find("<body")
        .and_then(|at| html[at..].find('>').map(|end| at + end + 1))
        .map_or(html, |start| &html[start..]);
    for ch in body.chars() {
        match ch {
            '<' => {
                in_tag = true;
                tag.clear();
            }
            '>' if in_tag => {
                in_tag = false;
                let name = tag
                    .trim_start_matches('/')
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let closing = tag.starts_with('/');
                match name.as_str() {
                    "br" => out.push('\n'),
                    "div" | "p" | "li" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "tr"
                        if closing && !out.ends_with('\n') =>
                    {
                        out.push('\n');
                    }
                    _ => {}
                }
            }
            _ if in_tag => tag.push(ch),
            _ => out.push(ch),
        }
    }
    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    decoded
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// The tags that show a picture or file in a note's HTML. What is inside an
/// `<object>` is text to those who read the note as text, so not part of it.
fn pictures(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut found = String::new();
    let mut at = 0;
    while let Some(start) = lower[at..].find('<').map(|start| at + start) {
        let Some(end) = lower[start..].find('>').map(|end| start + end + 1) else {
            break;
        };
        at = end;
        let name = lower[start + 1..end - 1]
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default();
        let close = match name {
            "img" => "",
            "object" => "</object>",
            _ => continue,
        };
        found.push_str(&format!("<div>{}{close}</div>", &html[start..end]));
    }
    found
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The first non-empty line, as Apple Notes titles a note.
pub(crate) fn title_of(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect()
}

fn date_of(text: Option<String>) -> Option<i64> {
    chrono::DateTime::parse_from_rfc2822(text?.trim())
        .ok()
        .map(|d| d.timestamp())
}

/// A note from its message.
fn note(folder: &str, uid: u64, stored: i64, raw: &[u8]) -> Note {
    let parsed = mime::parse_message(raw);
    let text = match &parsed.html_body {
        Some(html) => html_text(html),
        None => parsed.text_body.trim().to_string(),
    };
    let created = date_of(header(raw, "X-Mail-Created-Date")).unwrap_or(stored);
    let modified = date_of(header(raw, "Date")).unwrap_or(stored);
    let id = header(raw, "X-Universally-Unique-Identifier")
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 64
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .unwrap_or_else(|| format!("m{uid}"));
    let title = if parsed.subject.trim().is_empty() {
        title_of(&text)
    } else {
        parsed.subject.trim().to_string()
    };
    Note {
        id,
        title,
        text,
        created,
        modified,
        uid,
        folder: folder.to_string(),
    }
}

/// The notes folders as stored (any capitalisation), the top one first.
fn folders(root: &Path, domain: &str, local: &str) -> Result<Vec<String>> {
    let mut names: Vec<String> = imap_state::list_folders(root, domain, local)?
        .into_iter()
        .map(|f| f.name)
        .filter(|name| is_notes_folder(name))
        .collect();
    names.sort_by_key(|name| name.contains('/'));
    Ok(names)
}

/// The top notes folder's stored name, if there is one.
fn top_folder(root: &Path, domain: &str, local: &str) -> Result<Option<String>> {
    Ok(folders(root, domain, local)?
        .into_iter()
        .find(|name| !name.contains('/')))
}

/// Visit the account's notes with the messages holding them.
fn each(
    root: &Path,
    domain: &str,
    local: &str,
    visit: &mut dyn FnMut(Note, Vec<u8>),
) -> Result<()> {
    for folder in folders(root, domain, local)? {
        let mut missing = HashSet::new();
        let notes = loop {
            let (read, gone) = read_folder(root, domain, local, &folder)?;
            // An edit replaces the message, so one that went away since the
            // folder was listed has a newer version to look for. One missing
            // twice has no file.
            if gone.is_subset(&missing) {
                break read;
            }
            missing.extend(gone);
        };
        for Found { note, raw } in notes {
            visit(note, raw);
        }
    }
    Ok(())
}

/// The notes in a folder with their messages, and the UIDs of those that could
/// not be read.
fn read_folder(
    root: &Path,
    domain: &str,
    local: &str,
    folder: &str,
) -> Result<(Vec<Found>, HashSet<u64>)> {
    let (_, messages) = imap_state::load_folder(root, domain, local, folder)?;
    let mut read = Vec::new();
    let mut gone = HashSet::new();
    for message in messages {
        let deleted = |flag: &String| flag.eq_ignore_ascii_case("\\Deleted");
        if message.flags.iter().any(deleted) {
            continue;
        }
        match rmail_common::maildir::read_message_file(&message.path) {
            Ok(raw) => read.push(Found {
                note: note(folder, message.uid, message.internaldate, &raw),
                raw,
            }),
            Err(_) => {
                gone.insert(message.uid);
            }
        }
    }
    Ok((read, gone))
}

/// The account's notes (in `Notes` and its subfolders), most recently
/// changed first.
pub(crate) fn list(root: &Path, domain: &str, local: &str) -> Result<Vec<Note>> {
    let mut notes = Vec::new();
    each(root, domain, local, &mut |note, _| notes.push(note))?;
    notes.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.uid.cmp(&a.uid)));
    Ok(notes)
}

fn new_id() -> String {
    uuid_of(rand::random())
}

/// A note id for a device's new note: the same for the same device and
/// ClientId, so a retried Sync finds the note it stored.
pub(crate) fn device_note_id(device: &str, client: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(format!("note\0{device}\0{client}"));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid_of(bytes)
}

fn uuid_of(bytes: [u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The message a note is stored as, with the pictures and files `previous`,
/// the version it replaces, had.
fn message(address: &str, id: &str, text: &str, created: i64, previous: Option<&[u8]>) -> Vec<u8> {
    let now = chrono::Utc::now();
    let created = chrono::DateTime::from_timestamp(created, 0).unwrap_or(now);
    let title = title_of(text).replace(['\r', '\n'], " ");
    let mut body: String = text
        .lines()
        .map(|line| {
            if line.trim().is_empty() {
                "<div><br></div>".to_string()
            } else {
                format!("<div>{}</div>", escape_html(line))
            }
        })
        .collect();
    let parts = previous.map(mime::parts_besides_text).unwrap_or_default();
    if let Some(html) = previous.and_then(|raw| mime::parse_message(raw).html_body) {
        body.push_str(&pictures(&html));
    }
    let boundary = format!("=_note_{:032x}", rand::random::<u128>());
    let related = match parts.is_empty() {
        true => String::new(),
        false => format!(
            "Content-Type: multipart/related; type=\"text/html\"; boundary=\"{boundary}\"\r\n\r\n\
             --{boundary}\r\n"
        ),
    };
    let domain = address.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let mut message = format!(
        "From: {address}\r\nDate: {date}\r\nSubject: {subject}\r\n\
         X-Uniform-Type-Identifier: com.apple.mail-note\r\n\
         X-Universally-Unique-Identifier: {id}\r\nX-Mail-Created-Date: {created}\r\n\
         Message-Id: <{id}.{stamp}@{domain}>\r\nMIME-Version: 1.0\r\n{related}\
         Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n\
         <html><head></head><body>{body}</body></html>\r\n",
        date = now.to_rfc2822(),
        subject = mime_subject(&title),
        created = created.to_rfc2822(),
        stamp = now.timestamp_millis(),
    )
    .into_bytes();
    for part in &parts {
        message.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        message.extend_from_slice(part);
        message.extend_from_slice(b"\r\n");
    }
    if !parts.is_empty() {
        message.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    }
    message
}

/// A Subject header value: as it is when ASCII, else RFC 2047 encoded.
fn mime_subject(title: &str) -> String {
    use base64::Engine;
    if title.is_ascii() {
        title.to_string()
    } else {
        format!(
            "=?utf-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(title.as_bytes())
        )
    }
}

fn seen() -> Vec<String> {
    vec!["\\Seen".to_string()]
}

/// Store `text` as a new note, called `id` if one is given. Of the same new
/// note stored twice at once, one is kept.
pub(crate) fn create(
    root: &Path,
    address: &str,
    domain: &str,
    local: &str,
    id: Option<&str>,
    text: &str,
) -> Result<Note> {
    let folder = match top_folder(root, domain, local)? {
        Some(name) => name,
        None => {
            imap_state::create_folder(root, domain, local, FOLDER)?;
            FOLDER.to_string()
        }
    };
    let now = chrono::Utc::now().timestamp();
    let note_id = id.map_or_else(new_id, str::to_string);
    let data = message(address, &note_id, text.trim_end(), now, None);
    let (_, uid) = imap_state::append_message(root, domain, local, &folder, &data, seen())?;
    crate::busy::hooks::step("noted");
    // From what was stored, not by reading it again, which may fail.
    let made = note(&folder, uid, now, &data);
    if id.is_none() {
        return Ok(made);
    }
    let same = list(root, domain, local)?
        .into_iter()
        .filter(|n| n.id == note_id);
    // Whoever looks last sees them all, and each picks the same one.
    let mut same: Vec<Note> = same.collect();
    same.sort_by_key(|n| (n.folder != folder, n.uid));
    let mut same = same.into_iter();
    let Some(first) = same.next() else {
        return Ok(made);
    };
    for other in same.filter(|n| n.folder == folder) {
        imap_state::delete_message_by_uid(root, domain, local, &folder, other.uid)?;
    }
    Ok(first)
}

/// How often an edit is made again on the version another one stored in the
/// meantime. Each time somebody else got further, so this is never reached
/// by people.
const ATTEMPTS: usize = 50;

/// Store `text` as the new version of note `id`: its message is replaced, all
/// or nothing. `None` when there is no such note, as when it was deleted in the
/// meantime; an edit does not bring it back.
pub(crate) fn edit(
    root: &Path,
    address: &str,
    domain: &str,
    local: &str,
    id: &str,
    text: &str,
) -> Result<Option<Note>> {
    let lock = hold_lock(domain, local);
    let mut turn = None;
    for _ in 0..ATTEMPTS {
        let Some(previous) = find(root, domain, local, id)? else {
            if turn.is_none() {
                turn = Some(wait_for(&lock));
                continue;
            }
            return Ok(None);
        };
        crate::busy::hooks::step("note found");
        let (folder, uid) = (&previous.note.folder, previous.note.uid);
        // A note from elsewhere without an identifier gets one now.
        let note_id = match previous.note.id.starts_with('m') {
            true => new_id(),
            false => previous.note.id.clone(),
        };
        let data = message(
            address,
            &note_id,
            text.trim_end(),
            previous.note.created,
            Some(&previous.raw),
        );
        let stored =
            match imap_state::replace_data(root, domain, local, folder, uid, &data, &seen()) {
                Err(error) if error.is::<imap_state::LegalHold>() => {
                    if turn.is_none() {
                        turn = Some(wait_for(&lock));
                        continue;
                    }
                    replace_on_hold(root, domain, local, &previous.note, &data)?
                }
                replaced => replaced?.map(|replaced| replaced.uid),
            };
        let Some(uid) = stored else {
            // Edited, moved or deleted since it was found.
            continue;
        };
        crate::busy::hooks::step("noted");
        let now = chrono::Utc::now().timestamp();
        return Ok(Some(note(folder, uid, now, &data)));
    }
    anyhow::bail!("the note changes too often")
}

/// Held while a note on legal hold is replaced: that takes two steps, and
/// between them the note is in no notes folder. Whoever does not find a note
/// waits for this before saying that there is none.
fn hold_lock(domain: &str, local: &str) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(Default::default);
    let mut locks = wait_for(locks);
    // Only those in use are kept.
    locks.retain(|_, lock| Arc::strong_count(lock) > 1);
    locks
        .entry(format!("{local}@{domain}"))
        .or_default()
        .clone()
}

fn wait_for<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Replace a note's message on legal hold: the previous version is kept, out
/// of the way. `None` when it is not there any more. For the holder of
/// [`hold_lock`].
fn replace_on_hold(
    root: &Path,
    domain: &str,
    local: &str,
    previous: &Note,
    data: &[u8],
) -> Result<Option<u64>> {
    let (folder, uid) = (&previous.folder, previous.uid);
    let moved = match imap_state::move_message_by_uid(root, domain, local, folder, uid, "Trash") {
        Ok(None) => return Ok(None),
        Ok(moved) => moved,
        Err(error) if rmail_common::sqlite_pool::is_busy(&error) => return Err(error),
        Err(error) => {
            webmail_log!("warn", "old_note_not_moved", { "error": format!("{error:#}") });
            None
        }
    };
    let stored = imap_state::append_message(root, domain, local, folder, data, seen());
    if let (Err(_), Some(uid)) = (&stored, moved)
        && let Err(error) =
            imap_state::move_message_by_uid(root, domain, local, "Trash", uid, folder)
    {
        webmail_log!("error", "note_left_in_trash", { "error": format!("{error:#}") });
    }
    Ok(Some(stored?.1))
}

/// A note and the message holding it.
struct Found {
    note: Note,
    raw: Vec<u8>,
}

fn find(root: &Path, domain: &str, local: &str, id: &str) -> Result<Option<Found>> {
    let mut found: Option<Found> = None;
    each(root, domain, local, &mut |note, raw| {
        let newer = |old: &Found| (old.note.modified, old.note.uid) < (note.modified, note.uid);
        if note.id == id && found.as_ref().is_none_or(newer) {
            found = Some(Found { note, raw });
        }
    })?;
    Ok(found)
}

/// Delete note `id`; false when there is none. A version somebody stored in
/// the meantime goes too.
pub(crate) fn delete(root: &Path, domain: &str, local: &str, id: &str) -> Result<bool> {
    let lock = hold_lock(domain, local);
    let mut turn = None;
    let mut deleted = false;
    for _ in 0..ATTEMPTS {
        let Some(Found { note, .. }) = find(root, domain, local, id)? else {
            if turn.is_none() {
                turn = Some(wait_for(&lock));
                continue;
            }
            return Ok(deleted);
        };
        crate::busy::hooks::step("note found");
        imap_state::delete_message_by_uid(root, domain, local, &note.folder, note.uid)?;
        deleted = true;
    }
    anyhow::bail!("the note changes too often")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_are_stored_as_apple_notes_and_edited_in_place() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        imap_state::init_account(root, "example.test", "user").unwrap();
        assert!(list(root, "example.test", "user").unwrap().is_empty());
        let first = create(
            root,
            "user@example.test",
            "example.test",
            "user",
            None,
            "Groceries\nMilk & eggs\n\n<bread>",
        )
        .unwrap();
        assert_eq!(first.title, "Groceries");
        assert_eq!(first.text, "Groceries\nMilk & eggs\n\n<bread>");
        let (_, messages) = imap_state::load_folder(root, "example.test", "user", FOLDER).unwrap();
        let raw = std::fs::read(&messages[0].path).unwrap();
        assert_eq!(
            header(&raw, "X-Uniform-Type-Identifier").as_deref(),
            Some("com.apple.mail-note")
        );
        assert!(String::from_utf8_lossy(&raw).contains("<div>Milk &amp; eggs</div>"));

        let edited = edit(
            root,
            "user@example.test",
            "example.test",
            "user",
            &first.id,
            "Groceries\nMilk",
        )
        .unwrap()
        .unwrap();
        assert_eq!(edited.id, first.id, "the same note");
        assert_ne!(edited.uid, first.uid, "in a new message");
        assert_eq!(edited.created, first.created);
        let notes = list(root, "example.test", "user").unwrap();
        assert_eq!(notes.len(), 1, "the old message is gone");
        assert!(delete(root, "example.test", "user", &first.id).unwrap());
        assert!(list(root, "example.test", "user").unwrap().is_empty());
    }

    #[test]
    fn notes_in_apple_subfolders_and_other_capitalisation_are_found() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        imap_state::init_account(root, "example.test", "user").unwrap();
        imap_state::create_folder(root, "example.test", "user", "notes").unwrap();
        imap_state::create_folder(root, "example.test", "user", "notes/Work").unwrap();
        imap_state::append_message(
            root,
            "example.test",
            "user",
            "notes/Work",
            &message("user@example.test", "W-1", "Standup\nTuesday", 0, None),
            Vec::new(),
        )
        .unwrap();
        assert!(is_notes_folder("notes/Work") && !is_notes_folder("Notebook"));
        let made = create(
            root,
            "user@example.test",
            "example.test",
            "user",
            None,
            "Home\nPaint",
        )
        .unwrap();
        assert_eq!(
            made.folder, "notes",
            "the existing folder, as it is spelled"
        );
        let work = edit(
            root,
            "user@example.test",
            "example.test",
            "user",
            "W-1",
            "Standup\nWednesday",
        )
        .unwrap()
        .unwrap();
        assert_eq!(work.folder, "notes/Work", "an edit stays in its folder");
        let notes = list(root, "example.test", "user").unwrap();
        assert_eq!(notes.len(), 2);
        assert!(
            !imap_state::list_folders(root, "example.test", "user")
                .unwrap()
                .iter()
                .any(|f| f.name == "Notes"),
            "no second notes folder"
        );
        assert!(delete(root, "example.test", "user", "W-1").unwrap());
    }

    #[test]
    fn apple_html_reads_as_lines() {
        let html = "<html><head><style>x{}</style></head><body><div><b>Trip</b></div><div>Pack &amp; go<br></div><ul><li>Passport</li><li>Tickets</li></ul></body></html>";
        assert_eq!(html_text(html), "Trip\nPack & go\nPassport\nTickets");
    }

    const D: &str = "example.test";
    const USER: &str = "user@example.test";

    fn account() -> tempfile::TempDir {
        let td = tempfile::tempdir().unwrap();
        imap_state::init_account(td.path(), D, "user").unwrap();
        td
    }

    fn make(root: &Path, id: Option<&str>, text: &str) -> Note {
        create(root, USER, D, "user", id, text).unwrap()
    }

    fn change(root: &Path, id: &str, text: &str) -> Option<Note> {
        edit(root, USER, D, "user", id, text).unwrap()
    }

    fn all(root: &Path) -> Vec<Note> {
        list(root, D, "user").unwrap()
    }

    fn only_message(root: &Path) -> Vec<u8> {
        let (_, messages) = imap_state::load_folder(root, D, "user", FOLDER).unwrap();
        assert_eq!(messages.len(), 1);
        std::fs::read(&messages[0].path).unwrap()
    }

    /// Do `work` when this thread has found the note it is going to change.
    fn when_found(mut work: impl FnMut() + 'static) {
        crate::busy::hooks::on_step(Some(Box::new(move |step| {
            if step == "note found" {
                work();
            }
        })));
    }

    #[test]
    fn an_edit_keeps_pictures_and_files() {
        let td = account();
        let root = td.path();
        imap_state::create_folder(root, D, "user", FOLDER).unwrap();
        let apple = "From: user@example.test\r\nSubject: Boat\r\n\
            X-Uniform-Type-Identifier: com.apple.mail-note\r\n\
            X-Universally-Unique-Identifier: B-1\r\nMIME-Version: 1.0\r\n\
            Content-Type: multipart/related; boundary=outer\r\n\r\n\
            --outer\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
            <html><body><div>Boat</div><div><IMG src=\"cid:pic@x\" alt=\"a boat\"></div>\
            <div>Paint<object type=\"application/x-apple-msg-attachment\" data=\"cid:file@x\">plan</object></div></body></html>\r\n\
            --outer\r\nContent-Type: image/png; name=\"boat.png\"\r\n\
            Content-Transfer-Encoding: base64\r\nContent-Id: <pic@x>\r\n\r\niVBORw0KGgo=\r\n\
            --outer\r\nContent-Type: application/pdf\r\n\
            Content-Disposition: attachment;\r\n filename=\"plan.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\nContent-Id: <file@x>\r\n\r\nJVBERi0=\r\n\
            --outer--\r\n";
        imap_state::append_message(root, D, "user", FOLDER, apple.as_bytes(), Vec::new()).unwrap();
        let before = &all(root)[0];
        assert_eq!(before.text, "Boat\nPaintplan");
        // However often it is edited.
        for text in ["Boat\nPaint it <blue>", "Boat\nPaint it green"] {
            let edited = change(root, "B-1", text).unwrap();
            assert_eq!(edited.text, text);
            assert_eq!(all(root), [edited]);
            let raw = only_message(root);
            let parsed = mime::parse_message(&raw);
            let shown = parsed.html_body.unwrap();
            for tag in [
                "<div><IMG src=\"cid:pic@x\" alt=\"a boat\"></div>",
                "data=\"cid:file@x\"></object>",
            ] {
                assert_eq!(shown.matches(tag).count(), 1, "{shown}");
            }
            assert_eq!(parsed.inline_images.len(), 1);
            assert_eq!(parsed.inline_images[0].cid, "pic@x");
            let picture = mime::attachment_data(&raw, parsed.inline_images[0].part.index);
            assert_eq!(picture.unwrap().1, b"\x89PNG\r\n\x1a\n");
            assert_eq!(parsed.attachments.len(), 1);
            assert_eq!(parsed.attachments[0].filename, "plan.pdf");
            let file = mime::attachment_data(&raw, parsed.attachments[0].index);
            assert_eq!(file.unwrap().1, b"%PDF-");
            assert!(String::from_utf8_lossy(&raw).contains("Content-Id: <file@x>\r\n"));
        }
    }

    #[test]
    fn edits_at_once_leave_one_note() {
        let td = account();
        let root = td.path();
        let note = make(root, None, "Milk");
        std::thread::scope(|scope| {
            for number in 0..4 {
                let id = &note.id;
                scope.spawn(move || {
                    for turn in 0..3 {
                        let text = format!("Milk\n{number} {turn}");
                        assert_eq!(change(root, id, &text).unwrap().text, text);
                    }
                });
            }
        });
        let left = all(root);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].id == note.id && left[0].text.starts_with("Milk\n"));
    }

    #[test]
    fn a_new_note_stored_twice_at_once_is_one_note() {
        let td = account();
        let root = td.path();
        imap_state::create_folder(root, D, "user", FOLDER).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert_eq!(make(root, Some("DEVICE-1"), "Milk").id, "DEVICE-1"));
            }
        });
        assert_eq!(all(root).len(), 1);
    }

    #[test]
    fn an_edit_does_not_bring_a_deleted_note_back() {
        let td = account();
        let root = td.path().to_path_buf();
        let note = make(&root, None, "Milk");
        let (other, id) = (root.clone(), note.id.clone());
        when_found(move || {
            let (_, messages) = imap_state::load_folder(&other, D, "user", FOLDER).unwrap();
            assert!(messages.len() == 1 && !id.is_empty());
            let uid = messages[0].uid;
            imap_state::delete_message_by_uid(&other, D, "user", FOLDER, uid).unwrap();
        });
        let edited = change(&root, &note.id, "Milk\nEggs");
        crate::busy::hooks::on_step(None);
        assert_eq!(edited, None);
        assert!(all(&root).is_empty());
    }

    #[test]
    fn a_deletion_takes_the_version_stored_meanwhile() {
        let td = account();
        let root = td.path().to_path_buf();
        let note = make(&root, None, "Milk");
        let (other, id, mut once) = (root.clone(), note.id.clone(), true);
        when_found(move || {
            if std::mem::take(&mut once) {
                let (other, id) = (other.clone(), id.clone());
                // On another thread, where this hook is not.
                let edit = std::thread::spawn(move || change(&other, &id, "Milk\nEggs"));
                assert!(edit.join().unwrap().is_some());
            }
        });
        let deleted = delete(&root, D, "user", &note.id).unwrap();
        crate::busy::hooks::on_step(None);
        assert!(deleted && all(&root).is_empty());
    }

    #[test]
    fn on_legal_hold_the_previous_versions_are_kept_in_the_trash() {
        let td = account();
        let root = td.path();
        let note = make(root, None, "Milk");
        imap_state::set_legal_hold(root, D, "user", true).unwrap();
        std::thread::scope(|scope| {
            for number in 0..3 {
                let id = &note.id;
                scope.spawn(move || change(root, id, &format!("Milk {number}")).unwrap());
            }
        });
        assert_eq!(all(root).len(), 1);
        let (_, trash) = imap_state::load_folder(root, D, "user", "Trash").unwrap();
        assert_eq!(trash.len(), 3);
    }
}
