//! Notes: messages in the account's `Notes` folder, in the form Apple
//! Notes uses over IMAP (`X-Uniform-Type-Identifier: com.apple.mail-note`,
//! an HTML body whose first line is the title). iPhone and Mac Notes sync
//! them as an IMAP account's notes; webmail and ActiveSync phones show the
//! same notes.
//!
//! - A note keeps its `X-Universally-Unique-Identifier` across edits, while
//!   each edit replaces the message (a new UID), as Apple Notes does. Notes
//!   from elsewhere without one are known by where their message is. So is
//!   the older of two messages with one identifier, as a copy or an edit that
//!   was cut short on legal hold leaves: every name means one message.
//! - Webmail and phones edit notes as plain text; formatting a note had
//!   (bold, lists, checklists) does not survive an edit there. Its pictures
//!   and files do, after the text.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use anyhow::{Context, Result};
use rmail_common::{imap_state, mime};
use serde::Serialize;

/// The folder notes live in (Apple Notes' name for it).
pub(crate) const FOLDER: &str = "Notes";
/// The longest note accepted, in characters.
pub(crate) const MAX_TEXT: usize = 100_000;

/// The notes folder a message is in, or was when it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// `Notes` or one of Apple Notes' subfolders.
    pub name: String,
    mailbox_id: String,
    uidvalidity: u64,
}

impl Place {
    fn of(folder: &imap_state::Folder) -> Self {
        Self {
            name: folder.name.clone(),
            mailbox_id: folder.mailbox_id.clone(),
            uidvalidity: folder.uidvalidity,
        }
    }
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    /// Stable across edits, if the message has an identifier.
    pub id: String,
    pub title: String,
    pub text: String,
    /// Unix seconds.
    pub created: i64,
    pub modified: i64,
    /// The message's UID now (changes with every edit).
    #[serde(skip)]
    pub uid: u64,
    #[serde(skip)]
    pub folder: Place,
    #[serde(skip)]
    identifier: Option<String>,
}

impl Note {
    /// What changes with every edit: the message holding it.
    pub(crate) fn version(&self) -> String {
        format!("{}:{}", self.folder.name, self.uid)
    }

    /// The name for the message where it is, which no other ever has: UIDs
    /// alone repeat in every folder, and in one that was made again. An
    /// identifier has no dots, so it is never taken for one of these.
    fn at(&self) -> String {
        let place = &self.folder;
        format!("u.{}.{}.{}", place.mailbox_id, place.uidvalidity, self.uid)
    }

    /// The message, for changing it only if it is still the same.
    fn listed<'a>(&'a self, uid: &'a [u64; 1]) -> imap_state::Listed<'a> {
        imap_state::Listed {
            mailbox: &self.folder.name,
            uidvalidity: Some(self.folder.uidvalidity),
            uids: uid,
        }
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

/// Whether `id` is a UID with an `m`, which named notes without an identifier
/// before. Pages and phones may still have such names, and they fit a message
/// in each folder.
pub(crate) fn is_old_name(id: &str) -> bool {
    id.strip_prefix('m')
        .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()))
}

/// A note from its message.
fn note(folder: &Place, uid: u64, stored: i64, raw: &[u8]) -> Note {
    let parsed = mime::parse_message(raw);
    let text = match &parsed.html_body {
        Some(html) => html_text(html),
        None => parsed.text_body.trim().to_string(),
    };
    let created = date_of(header(raw, "X-Mail-Created-Date")).unwrap_or(stored);
    let modified = date_of(header(raw, "Date")).unwrap_or(stored);
    let identifier = header(raw, "X-Universally-Unique-Identifier").filter(|id| {
        !id.is_empty()
            && id.len() <= 64
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !is_old_name(id)
    });
    let title = if parsed.subject.trim().is_empty() {
        title_of(&text)
    } else {
        parsed.subject.trim().to_string()
    };
    let mut note = Note {
        id: String::new(),
        title,
        text,
        created,
        modified,
        uid,
        folder: folder.clone(),
        identifier,
    };
    note.id = note.identifier.clone().unwrap_or_else(|| note.at());
    note
}

/// What the note a phone calls `old` is called now, given the version the phone
/// has of it. Nothing when a second note fits the name: it is not known then
/// which of them the phone means.
pub(crate) fn renamed<'a>(notes: &'a [Note], old: &str, version: &str) -> Option<&'a Note> {
    let uid: u64 = old.strip_prefix('m')?.parse().ok()?;
    let mut fits = notes
        .iter()
        .filter(|note| note.uid == uid && note.identifier.is_none());
    let one = fits.next().filter(|note| note.version() == version)?;
    fits.next().is_none().then_some(one)
}

/// The current one of messages with the same identifier. An edit stores a new
/// message in the folder, so there the UID tells, whatever the clock of the
/// phone it was made on says.
fn newest<'a>(same: impl Iterator<Item = &'a Note>) -> Option<&'a Note> {
    let mut latest: HashMap<&str, &Note> = HashMap::new();
    for note in same {
        let known = latest.entry(&note.folder.name).or_insert(note);
        if note.uid > known.uid {
            *known = note;
        }
    }
    latest
        .into_values()
        .max_by_key(|note| (note.modified, &note.folder.name))
}

/// The notes folders as stored (any capitalisation), the top one first.
fn folders(root: &Path, domain: &str, local: &str) -> Result<Vec<Place>> {
    let mut folders: Vec<Place> = imap_state::list_folders(root, domain, local)?
        .iter()
        .filter(|folder| is_notes_folder(&folder.name))
        .map(Place::of)
        .collect();
    folders.sort_by_key(|folder| folder.name.contains('/'));
    Ok(folders)
}

/// The top notes folder, if there is one.
fn top_folder(root: &Path, domain: &str, local: &str) -> Result<Option<Place>> {
    Ok(folders(root, domain, local)?
        .into_iter()
        .find(|folder| !folder.name.contains('/')))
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
            let (read, gone) = read_folder(root, domain, local, &folder.name)?;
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
    let (folder, messages) = imap_state::load_folder(root, domain, local, folder)?;
    let folder = Place::of(&folder);
    let mut read = Vec::new();
    let mut gone = HashSet::new();
    for message in messages {
        let deleted = |flag: &String| flag.eq_ignore_ascii_case("\\Deleted");
        if message.flags.iter().any(deleted) {
            continue;
        }
        match rmail_common::maildir::read_message_file(&message.path) {
            Ok(raw) => read.push(Found {
                note: note(&folder, message.uid, message.internaldate, &raw),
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
    let read = || {
        let mut notes = Vec::new();
        each(root, domain, local, &mut |note, _| notes.push(note))?;
        let older = older_versions(&notes);
        Ok::<_, anyhow::Error>((notes, older))
    };
    let (mut notes, mut older) = read()?;
    if !older.is_empty() {
        // Perhaps an edit is just replacing one on legal hold.
        drop(wait_for(&hold_lock(domain, local)));
        (notes, older) = read()?;
    }
    for at in older {
        notes[at].id = notes[at].at();
    }
    notes.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.uid.cmp(&a.uid)));
    Ok(notes)
}

/// Which of `notes` have an identifier that a newer one has too.
fn older_versions(notes: &[Note]) -> Vec<usize> {
    let mut same: HashMap<&str, Vec<usize>> = HashMap::new();
    for (at, note) in notes.iter().enumerate() {
        if let Some(identifier) = &note.identifier {
            same.entry(identifier).or_default().push(at);
        }
    }
    let mut older = Vec::new();
    for same in same.into_values().filter(|same| same.len() > 1) {
        let current = newest(same.iter().map(|at| &notes[*at])).map(Note::at);
        older.extend(
            same.into_iter()
                .filter(|at| Some(notes[*at].at()) != current),
        );
    }
    older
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
        Some(folder) => folder,
        None => {
            imap_state::create_folder(root, domain, local, FOLDER)?;
            top_folder(root, domain, local)?.context("the notes folder is gone")?
        }
    };
    let now = chrono::Utc::now().timestamp();
    let note_id = id.map_or_else(new_id, str::to_string);
    let data = message(address, &note_id, text.trim_end(), now, None);
    let (_, uid) = imap_state::append_message(root, domain, local, &folder.name, &data, seen())?;
    crate::busy::hooks::step("noted");
    // From what was stored, not by reading it again, which may fail.
    let made = note(&folder, uid, now, &data);
    if id.is_none() {
        return Ok(made);
    }
    let mut same = Vec::new();
    each(root, domain, local, &mut |note, _| {
        if note.identifier.as_deref() == Some(&note_id) {
            same.push(note);
        }
    })?;
    // Whoever looks last sees them all, and each picks the same one.
    same.sort_by_key(|n| (n.folder.name != folder.name, n.uid));
    let mut same = same.into_iter();
    let Some(first) = same.next() else {
        return Ok(made);
    };
    for other in same.filter(|n| n.folder.name == folder.name) {
        imap_state::delete_message_by_uid(root, domain, local, &folder.name, other.uid)?;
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
    let mut others = None;
    for _ in 0..ATTEMPTS {
        let Some(previous) = find(root, domain, local, id, &mut others)? else {
            return Ok(None);
        };
        crate::busy::hooks::step("note found");
        // A note known by where it is gets an identifier now. If it has one, a
        // newer note goes by that.
        let note_id = match previous.note.identifier.as_deref() == Some(id) {
            true => id.to_string(),
            false => new_id(),
        };
        let data = message(
            address,
            &note_id,
            text.trim_end(),
            previous.note.created,
            Some(&previous.raw),
        );
        let uid = [previous.note.uid];
        let listed = previous.note.listed(&uid);
        let stored = match imap_state::replace_data(root, domain, local, listed, &data, &seen()) {
            Err(error) if error.is::<imap_state::LegalHold>() => {
                if turn.is_none() {
                    turn = Some(wait_for(&lock));
                    continue;
                }
                Some(replace_on_hold(root, domain, local, &previous.note, &data)?)
            }
            replaced => unless_replaced(replaced)?
                .flatten()
                .map(|stored| stored.uid),
        };
        let Some(uid) = stored else {
            // Edited, moved or deleted since it was found.
            continue;
        };
        crate::busy::hooks::step("noted");
        let now = chrono::Utc::now().timestamp();
        return Ok(Some(note(&previous.note.folder, uid, now, &data)));
    }
    anyhow::bail!("the note changes too often")
}

/// `None` when the folder is not the one the note was in any more.
fn unless_replaced<T>(done: Result<T>) -> Result<Option<T>> {
    match done {
        Err(error) if error.is::<imap_state::FolderReplaced>() => Ok(None),
        done => done.map(Some),
    }
}

/// Held while a note on legal hold is replaced: that takes two steps, and
/// between them there are two versions of it. Edits take turns, and whoever
/// finds two waits for this and looks again.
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
/// of the way. The new one is stored first: whatever happens in between, the
/// worst is that both are there, and nobody loses what they wrote. For the
/// holder of [`hold_lock`].
fn replace_on_hold(
    root: &Path,
    domain: &str,
    local: &str,
    previous: &Note,
    data: &[u8],
) -> Result<u64> {
    let folder = &previous.folder.name;
    let (_, uid) = imap_state::append_message(root, domain, local, folder, data, seen())?;
    crate::busy::hooks::step("new version stored");
    let old = [previous.uid];
    let old = previous.listed(&old);
    let moved = imap_state::transfer_messages(root, domain, local, old, "Trash", true);
    if let Err(error) = unless_replaced(moved) {
        webmail_log!("warn", "old_note_not_moved", { "error": format!("{error:#}") });
    }
    Ok(uid)
}

/// A note and the message holding it.
struct Found {
    note: Note,
    raw: Vec<u8>,
}

/// The note called `id`. Other messages that have the identifier when it is
/// first looked for are not this note, so looking again for a version stored in
/// the meantime does not take one of them instead: `others` keeps them.
fn find(
    root: &Path,
    domain: &str,
    local: &str,
    id: &str,
    others: &mut Option<HashSet<String>>,
) -> Result<Option<Found>> {
    let mut same: Vec<Found> = Vec::new();
    each(root, domain, local, &mut |note, raw| {
        let at = note.at();
        let other = others.as_ref().is_some_and(|others| others.contains(&at));
        if !other && (at == id || note.identifier.as_deref() == Some(id)) {
            same.push(Found { note, raw });
        }
    })?;
    let at = newest(same.iter().map(|found| &found.note)).map(Note::at);
    if others.is_none() {
        let known = same.iter().map(|found| found.note.at());
        *others = Some(known.filter(|other| Some(other) != at.as_ref()).collect());
    }
    Ok(same.into_iter().find(|found| Some(found.note.at()) == at))
}

/// Delete note `id`; false when there is none. If somebody stored a new version
/// in the meantime, that one goes.
pub(crate) fn delete(root: &Path, domain: &str, local: &str, id: &str) -> Result<bool> {
    let mut others = None;
    for _ in 0..ATTEMPTS {
        let Some(Found { note, .. }) = find(root, domain, local, id, &mut others)? else {
            return Ok(false);
        };
        crate::busy::hooks::step("note found");
        let uid = [note.uid];
        let deleted = imap_state::delete_messages(root, domain, local, note.listed(&uid));
        if unless_replaced(deleted)?.is_some_and(|deleted| !deleted.is_empty()) {
            return Ok(true);
        }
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
            made.folder.name, "notes",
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
        assert_eq!(
            work.folder.name, "notes/Work",
            "an edit stays in its folder"
        );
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
    fn every_edit_keeps_a_text_without_a_name() {
        let td = account();
        let root = td.path();
        imap_state::create_folder(root, D, "user", FOLDER).unwrap();
        let part = |text: &str| format!("--o\r\nContent-Type: text/plain\r\n\r\n{text}\r\n");
        let plain = format!(
            "Subject: Plain\r\nX-Universally-Unique-Identifier: P-1\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=o\r\n\r\n{}{}--o--\r\n",
            part("Plain"),
            part("a second text"),
        );
        imap_state::append_message(root, D, "user", FOLDER, plain.as_bytes(), Vec::new()).unwrap();
        for text in ["Once", "Twice", "Three times"] {
            assert_eq!(change(root, "P-1", text).unwrap().text, text);
            let raw = String::from_utf8(only_message(root)).unwrap();
            assert_eq!(raw.matches("a second text").count(), 1, "{raw}");
            assert!(!raw.contains("Plain"), "{raw}");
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

    /// A note from elsewhere in `folder`, with an identifier or without.
    fn foreign(root: &Path, folder: &str, identifier: Option<&str>, text: &str) -> u64 {
        let raw = message(USER, "X-1", text, 0, None);
        let raw = String::from_utf8(raw).unwrap();
        let line = "X-Universally-Unique-Identifier: X-1\r\n";
        let own = identifier.map(|id| line.replace("X-1", id));
        let raw = raw.replace(line, &own.unwrap_or_default());
        let stored =
            imap_state::append_message(root, D, "user", folder, raw.as_bytes(), Vec::new());
        stored.unwrap().1
    }

    fn texts(root: &Path) -> Vec<String> {
        let mut texts: Vec<String> = all(root).into_iter().map(|note| note.text).collect();
        texts.sort();
        texts
    }

    fn named(root: &Path, text: &str) -> String {
        let found = all(root).into_iter().find(|note| note.text == text);
        found.unwrap().id
    }

    #[test]
    fn notes_with_the_same_uid_in_two_folders_are_two_notes() {
        let td = account();
        let root = td.path();
        for folder in ["Notes", "Notes/Home", "Notes/Work"] {
            imap_state::create_folder(root, D, "user", folder).unwrap();
        }
        assert_eq!(foreign(root, "Notes/Home", None, "Paint"), 1);
        assert_eq!(foreign(root, "Notes/Work", None, "Budget"), 1);
        assert_eq!(foreign(root, "Notes", Some("m1"), "Milk"), 1);
        // What they were called before says nothing about the folder.
        for old in ["m1", "m2", "", "u", "u..1.1"] {
            assert_eq!(change(root, old, "Lost"), None, "{old}");
            assert!(!delete(root, D, "user", old).unwrap(), "{old}");
        }
        assert_eq!(texts(root), ["Budget", "Milk", "Paint"]);
        let (paint, budget) = (named(root, "Paint"), named(root, "Budget"));
        let edited = change(root, &paint, "Paint it blue").unwrap();
        assert_eq!(edited.folder.name, "Notes/Home");
        assert_eq!(texts(root), ["Budget", "Milk", "Paint it blue"]);
        // It has an identifier from here on, and the old name is no other's.
        assert_eq!(named(root, "Paint it blue"), edited.id);
        assert_eq!(change(root, &paint, "Lost"), None);
        assert!(!delete(root, D, "user", &paint).unwrap());
        assert!(delete(root, D, "user", &budget).unwrap());
        assert!(!delete(root, D, "user", &budget).unwrap());
        assert_eq!(texts(root), ["Milk", "Paint it blue"]);
    }

    #[test]
    fn a_folder_made_again_has_none_of_the_notes_of_the_old_one() {
        let td = account();
        let root = td.path().to_path_buf();
        let remake = |root: &Path, text: &str| {
            let _ = imap_state::delete_folder(root, D, "user", "Notes/Home");
            imap_state::create_folder(root, D, "user", "Notes/Home").unwrap();
            assert_eq!(foreign(root, "Notes/Home", None, text), 1);
        };
        imap_state::create_folder(&root, D, "user", FOLDER).unwrap();
        remake(&root, "Paint");
        let paint = named(&root, "Paint");
        remake(&root, "Garden");
        assert_eq!(change(&root, &paint, "Lost"), None);
        assert!(!delete(&root, D, "user", &paint).unwrap());
        assert_eq!(texts(&root), ["Garden"]);
        // Nor when that happens after the note was found.
        for edits in [true, false] {
            let garden = named(&root, "Garden");
            let (other, mut once) = (root.clone(), true);
            when_found(move || {
                if std::mem::take(&mut once) {
                    remake(&other, "Garden");
                }
            });
            match edits {
                true => assert_eq!(change(&root, &garden, "Lost"), None),
                false => assert!(!delete(&root, D, "user", &garden).unwrap()),
            }
            crate::busy::hooks::on_step(None);
            assert_eq!(texts(&root), ["Garden"]);
        }
    }

    #[test]
    fn of_two_messages_with_one_identifier_one_is_changed() {
        let td = account();
        let root = td.path();
        for folder in ["Notes", "Notes/Home"] {
            imap_state::create_folder(root, D, "user", folder).unwrap();
        }
        foreign(root, "Notes", Some("A-1"), "Old");
        foreign(root, "Notes", Some("A-1"), "New");
        foreign(root, "Notes/Home", Some("A-1"), "Copy");
        let ids: HashSet<String> = all(root).into_iter().map(|note| note.id).collect();
        assert_eq!(ids.len(), 3, "each has a name of its own: {ids:?}");
        assert!(ids.contains("A-1"));
        let current = all(root).into_iter().find(|note| note.id == "A-1").unwrap();
        assert_ne!(current.text, "Old");
        let edited = change(root, "A-1", "Newer").unwrap();
        assert_eq!((edited.id.as_str(), all(root).len()), ("A-1", 3));
        // The other one keeps what it says and does not take over the name.
        let old = named(root, "Old");
        assert_ne!(change(root, &old, "Old one").unwrap().id, "A-1");
        // One deletion, one note; also when it is gone just then.
        let other = root.to_path_buf();
        when_found(move || {
            let uid = [edited.uid];
            imap_state::delete_messages(&other, D, "user", edited.listed(&uid)).unwrap();
        });
        assert!(!delete(root, D, "user", "A-1").unwrap());
        crate::busy::hooks::on_step(None);
        assert_eq!(all(root).len(), 2);
        assert!(delete(root, D, "user", "A-1").unwrap());
        assert_eq!(texts(root), ["Old one"]);
    }

    #[test]
    fn an_edit_on_legal_hold_that_is_cut_short_loses_nothing() {
        let td = account();
        let root = td.path().to_path_buf();
        let note = make(&root, None, "Milk");
        imap_state::set_legal_hold(&root, D, "user", true).unwrap();
        let (edit, id) = (root.clone(), note.id.clone());
        let stopped = std::thread::spawn(move || {
            crate::busy::hooks::on_step(Some(Box::new(|step| {
                assert_ne!(step, "new version stored", "stopped here");
            })));
            change(&edit, &id, "Milk\nEggs")
        });
        assert!(stopped.join().is_err());
        // Both are there, and the note is the new one.
        assert_eq!(texts(&root), ["Milk", "Milk\nEggs"]);
        assert_eq!(named(&root, "Milk\nEggs"), note.id);
        assert_ne!(named(&root, "Milk"), note.id);
        change(&root, &note.id, "Milk\nEggs\nTea").unwrap();
        assert_eq!(texts(&root), ["Milk", "Milk\nEggs\nTea"]);
        let (_, trash) = imap_state::load_folder(&root, D, "user", "Trash").unwrap();
        assert_eq!(trash.len(), 1);
    }

    #[test]
    fn a_note_on_legal_hold_is_always_there_once() {
        let td = account();
        let root = td.path().to_path_buf();
        let note = make(&root, None, "Milk");
        imap_state::set_legal_hold(&root, D, "user", true).unwrap();
        // Someone lists the notes between the two steps, and waits.
        let (seen, listed) = std::sync::mpsc::channel();
        let (other, seen_by) = (root.clone(), seen.clone());
        crate::busy::hooks::on_step(Some(Box::new(move |step| {
            if step == "new version stored" {
                let (other, seen) = (other.clone(), seen_by.clone());
                std::thread::spawn(move || seen.send(texts(&other)).unwrap());
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })));
        change(&root, &note.id, "Milk\nEggs").unwrap();
        crate::busy::hooks::on_step(None);
        assert_eq!(listed.recv().unwrap(), ["Milk\nEggs"]);
        // A clock that was ahead does not make the old version the note.
        let old = String::from_utf8(message(USER, "C-1", "Old", 0, None)).unwrap();
        let date = header(old.as_bytes(), "Date").unwrap();
        let ahead = old.replace(&date, "Fri, 01 Jan 2100 00:00:00 +0000");
        imap_state::append_message(&root, D, "user", FOLDER, ahead.as_bytes(), Vec::new()).unwrap();
        assert_eq!(change(&root, "C-1", "New").unwrap().id, "C-1");
        assert_eq!(change(&root, "C-1", "Newer").unwrap().id, "C-1");
        assert_eq!(texts(&root), ["Milk\nEggs", "Newer"]);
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
