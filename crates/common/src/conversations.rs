//! Messages grouped into conversations, as webmail shows them.
//!
//! **What belongs together.** Messages that refer to each other (Message-ID,
//! In-Reply-To, References) *and* are about the same subject. A subject alone
//! never joins two messages: every other mail is called "Hello" or "Invoice".
//! References alone do not either: people start something new by answering an
//! old message, and whoever knows a Message-ID could put any subject under it.
//!
//! **Not the threads of JMAP and IMAP.** Those ids are made from references
//! too, but may never change once given out (RFC 8621, RFC 8474). When a
//! message arrives late and connects two threads, they stay two. Here
//! `conversation_threads` notes that they are one, and the messages of one half
//! move to the other half's conversation. What arrives in Junk changes nothing
//! about the others: it has conversations of its own, and is sorted once more
//! when somebody takes it out of there.
//!
//! **In the database** each row of `messages` has its `conversation_id`, and
//! `leads` says whether it is the newest message of its conversation in its
//! folder. A page of conversations is a page of the messages that lead, read
//! from an index like any other. Triggers keep `leads` right whatever adds,
//! moves or deletes messages, a program of an earlier version too.
//!
//! **When messages are sorted.** A message has no conversation at first, and
//! then stands for itself. [`sort_new`] gives it one when somebody looks at
//! conversations: an account nobody does that with costs nothing. It reads
//! each message once, the newest first, so in a large account the first page
//! is right at once and the rest follows in the background ([`sort_later`]).

use crate::folder_sync::{SLICE_GAP, reconcile_folder};
use crate::folder_view::MESSAGE_COLUMNS;
use crate::imap_state::{
    self, Folder, Message, add_column_if_missing, flags_from_text, folder_id, read_messages,
    with_folder,
};
use crate::jmap::store::{self, Summary};
use crate::maildir::{mailbox_dir, message_path, read_message_file};
use crate::sqlite_pool::Brief;
use crate::state_indexes::{self, Replaced};
use crate::subject::topic;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Messages in one conversation. A monitoring system that puts every report
/// under the same Message-ID gets several: one row, one page and one action
/// stay small.
#[cfg(not(test))]
pub const MAX_MESSAGES: usize = 1_000;
#[cfg(test)]
pub const MAX_MESSAGES: usize = 20;
/// Messages sorted before a list is shown: more than a page of it, and as many
/// of the newest elsewhere, as replies are in Sent.
const AT_ONCE: usize = 200;
/// How long that may take; the rest follows in the background.
const AT_ONCE_TIME: Duration = Duration::from_millis(400);
/// Messages whose files are read before a transaction.
const BATCH: usize = 50;
/// When a transaction is committed though messages of the batch are left:
/// deliveries wait for it.
const LOCKED_TIME: Duration = Duration::from_millis(100);
/// Threads that one message connects at most. An answer knows one; more is a
/// digest, or somebody who wants to keep the server busy.
const MAX_JOINS: usize = 20;
/// Two groups with as many messages each stay two: moving either would keep
/// others from writing for too long, and nobody reads such an exchange.
const TOO_LARGE: i64 = 4_096;
/// Messages after which one message connects nothing more, for the same reason.
const MAX_MOVED: i64 = 4_096;
/// People named in a row: who began, and who wrote last.
const PEOPLE: usize = 4;

/// SQL for the newest message of a conversation in a folder.
fn newest(row: &str, more: &str) -> String {
    format!(
        "(SELECT id FROM messages
          WHERE conversation_id = {row}.conversation_id AND folder_id = {row}.folder_id
          ORDER BY internaldate DESC, uid DESC LIMIT {more})"
    )
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "messages", "conversation_id", "INTEGER")?;
    add_column_if_missing(conn, "messages", "leads", "INTEGER NOT NULL DEFAULT 1")?;
    // Of an old conversation, somebody else leads, or nothing is left. In the
    // new one, only the newest does: before this it was the newest or the
    // second newest.
    let left = format!(
        "UPDATE messages SET leads = 1 WHERE leads = 0 AND id = {};
         DELETE FROM conversations WHERE id = OLD.conversation_id AND NOT EXISTS
             (SELECT 1 FROM messages WHERE conversation_id = OLD.conversation_id);",
        newest("OLD", "1")
    );
    let entered = format!(
        "UPDATE messages SET leads = NEW.conversation_id IS NULL WHERE id = NEW.id;
         UPDATE messages SET leads = 0 WHERE leads = 1 AND id IN {};
         UPDATE messages SET leads = 1 WHERE leads = 0 AND id = {};",
        newest("NEW", "2"),
        newest("NEW", "1")
    );
    conn.execute_batch(&format!(
        "
        CREATE TABLE IF NOT EXISTS conversations(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            root TEXT NOT NULL,
            topic INTEGER NOT NULL,
            part INTEGER NOT NULL,
            UNIQUE(root, topic, part)
        );
        CREATE TABLE IF NOT EXISTS conversation_threads(
            thread_id TEXT PRIMARY KEY,
            root TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_conversation_threads_root ON conversation_threads(root);
        CREATE INDEX IF NOT EXISTS idx_messages_conversation
            ON messages(conversation_id, folder_id, internaldate, uid)
            WHERE conversation_id IS NOT NULL;
        CREATE TRIGGER IF NOT EXISTS conversation_message_copied AFTER INSERT ON messages
            WHEN NEW.conversation_id IS NULL AND NEW.email_id IS NOT NULL
        BEGIN
            UPDATE messages SET conversation_id = c.conversation_id
                FROM (SELECT m.conversation_id FROM messages m JOIN folders f ON f.id = m.folder_id
                      WHERE m.email_id = NEW.email_id AND m.conversation_id IS NOT NULL
                        AND (NOT {JUNK} OR (SELECT {JUNK} FROM folders f WHERE f.id = NEW.folder_id))
                      LIMIT 1) c
                WHERE id = NEW.id;
        END;
        CREATE TRIGGER IF NOT EXISTS conversation_message_sorted
            AFTER UPDATE OF conversation_id, folder_id ON messages
            WHEN OLD.conversation_id IS NOT NEW.conversation_id
              OR OLD.folder_id != NEW.folder_id
        BEGIN {left} {entered} END;
        CREATE TRIGGER IF NOT EXISTS conversation_message_deleted AFTER DELETE ON messages
            WHEN OLD.leads = 1 AND OLD.conversation_id IS NOT NULL
        BEGIN {left} END;
        "
    ))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Sorting

/// SQL that is true for a folder of junk, and one of what was thrown away.
pub(crate) const JUNK: &str = "(f.name = 'Junk' OR f.name LIKE 'Junk/%')";
const TRASH: &str = "(f.name = 'Trash' OR f.name LIKE 'Trash/%')";

/// A message without a conversation, and where one of its copies is.
struct Unsorted {
    email_id: String,
    folder: String,
    subdir: String,
    filename: String,
    internaldate: i64,
}

/// Whether any message waits to be sorted.
fn any_unsorted(conn: &Connection) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM messages WHERE conversation_id IS NULL LIMIT 1")?
        .exists([])?)
}

/// Up to `limit` messages to sort next, half of them the newest of `folder`,
/// and then the newest of the account.
fn unsorted(conn: &Connection, folder: Option<&str>, limit: usize) -> Result<Vec<Unsorted>> {
    let folders = conn
        .prepare_cached("SELECT id, name FROM folders")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(i64, String)>>>()?;
    let mut newest_in = conn.prepare_cached(
        "SELECT email_id, subdir, filename, internaldate FROM messages
         WHERE folder_id = ?1 AND conversation_id IS NULL AND email_id IS NOT NULL
         ORDER BY internaldate DESC, uid DESC LIMIT ?2",
    )?;
    let mut found = Vec::new();
    for (id, name) in &folders {
        let rows = newest_in.query_map(params![id, limit as i64], |row| {
            Ok(Unsorted {
                email_id: row.get(0)?,
                folder: name.clone(),
                subdir: row.get(1)?,
                filename: row.get(2)?,
                internaldate: row.get(3)?,
            })
        })?;
        for (index, row) in rows.enumerate() {
            let first = index < limit / 2 && folder == Some(name.as_str());
            found.push((first, row?));
        }
    }
    found.sort_by_key(|(first, one)| std::cmp::Reverse((*first, one.internaldate)));
    let mut seen = HashSet::new();
    let mut found = found.into_iter().map(|(_, one)| one).collect::<Vec<_>>();
    found.retain(|one| seen.insert(one.email_id.clone()));
    found.truncate(limit);
    Ok(found)
}

struct Account<'a> {
    root: &'a Path,
    domain: &'a str,
    localpart: &'a str,
}

/// Sort these messages, and return how many got a conversation. One that was
/// deleted, changed or sorted meanwhile is left, and so are the last ones when
/// it takes until `deadline`: at least one is always tried.
fn sort(
    conn: &Connection,
    account: &Account<'_>,
    batch: &[Unsorted],
    deadline: Option<Instant>,
) -> Result<usize> {
    let late = || deadline.is_some_and(|deadline| Instant::now() >= deadline);
    // The files are read before the lock is taken.
    let mut read = VecDeque::new();
    for one in batch {
        if late() && !read.is_empty() {
            break;
        }
        read.push_back((one, account.read(one)));
    }
    let mut sorted = 0;
    while !read.is_empty() {
        let tx = state_indexes::begin(conn)?;
        let locked = Instant::now();
        while let Some((one, summary)) = read.pop_front() {
            sorted += usize::from(sort_one(&tx, one, summary)?);
            if locked.elapsed() >= LOCKED_TIME {
                break;
            }
        }
        tx.commit()?;
        if late() {
            break;
        }
        if !read.is_empty() {
            std::thread::sleep(SLICE_GAP / 4);
        }
    }
    Ok(sorted)
}

impl Account<'_> {
    fn read(&self, one: &Unsorted) -> Option<Summary> {
        let dir = mailbox_dir(self.root, self.domain, self.localpart, &one.folder).ok()?;
        let path = message_path(&dir, &one.subdir, &one.filename).ok()?;
        Some(store::summarize(&read_message_file(&path).ok()?))
    }
}

fn sort_one(tx: &Connection, one: &Unsorted, summary: Option<Summary>) -> Result<bool> {
    let copies: Option<(i64, i64, bool)> = tx
        .prepare_cached(&format!(
            "SELECT MIN(m.internaldate), MIN(m.size), MIN({JUNK})
             FROM messages m JOIN folders f ON f.id = m.folder_id
             WHERE m.email_id = ?1 AND m.conversation_id IS NULL HAVING COUNT(*) > 0"
        ))?
        .query_row([&one.email_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((received_at, size, junk)) = copies else {
        return Ok(false);
    };
    let id = match summary {
        Some(summary) => {
            store::index_email(tx, &one.email_id, received_at, size, &summary)?;
            let thread: String = tx
                .prepare_cached("SELECT thread_id FROM jmap_emails WHERE email_id = ?1")?
                .query_row([&one.email_id], |row| row.get(0))?;
            let root = match junk {
                true => format!("junk {}", root_of(tx, &thread)?),
                false => connect(tx, &thread, &summary)?,
            };
            place(tx, &root, topic_key(&summary.subject), one.internaldate)?
        }
        None if still_at(tx, one)? => {
            // It cannot be read, and will not be tried again and again.
            place(tx, &one.email_id, 0, one.internaldate)?
        }
        None => return Ok(false),
    };
    tx.prepare_cached("UPDATE messages SET conversation_id = ?1 WHERE email_id = ?2")?
        .execute(params![id, one.email_id])?;
    Ok(true)
}

fn still_at(tx: &Connection, one: &Unsorted) -> Result<bool> {
    Ok(tx
        .prepare_cached(
            "SELECT 1 FROM messages m JOIN folders f ON f.id = m.folder_id
             WHERE f.name = ?1 AND m.filename = ?2 AND m.subdir = ?3 AND m.email_id = ?4",
        )?
        .exists(params![one.folder, one.filename, one.subdir, one.email_id])?)
}

/// A number for the topic of a subject; 0 when it says nothing.
fn topic_key(subject: &str) -> i64 {
    let topic = topic(subject);
    if topic.is_empty() {
        return 0;
    }
    let digest = Sha256::digest(topic.as_bytes());
    let start = digest[..8].try_into().expect("32 bytes");
    match i64::from_be_bytes(start) {
        0 => 1,
        key => key,
    }
}

/// What stands for all threads that are connected with `thread`.
fn root_of(tx: &Connection, thread: &str) -> Result<String> {
    Ok(tx
        .prepare_cached("SELECT root FROM conversation_threads WHERE thread_id = ?1")?
        .query_row([thread], |row| row.get(0))
        .optional()?
        .unwrap_or_else(|| thread.to_string()))
}

/// The same, after a message of `thread` connected the threads it refers to,
/// those nearest to it first.
fn connect(tx: &Connection, thread: &str, summary: &Summary) -> Result<String> {
    let mut kept = root_of(tx, thread)?;
    let mut joins = 0;
    let mut moved = 0;
    for reference in summary.refs.iter().rev() {
        let Some(thread) = store::thread_of_reference(tx, reference)? else {
            continue;
        };
        let other = root_of(tx, &thread)?;
        if other != kept {
            let messages;
            (kept, messages) = join(tx, kept, other)?;
            joins += 1;
            moved += messages;
            if joins == MAX_JOINS || moved >= MAX_MOVED {
                break;
            }
        }
    }
    Ok(kept)
}

/// Whether there are at least as many messages under `a` as under `b`, and how
/// many the smaller one has; `None` when both have [`TOO_LARGE`] or more. Both
/// are counted only as far as the smaller one goes: a mail that joins many
/// small ones to a large one does not have the large one counted each time.
fn at_least_as_large(tx: &Connection, a: &str, b: &str) -> Result<Option<(bool, i64)>> {
    let mut count = tx.prepare_cached(
        "SELECT COUNT(*) FROM (
             SELECT 1 FROM conversations c JOIN messages m ON m.conversation_id = c.id
             WHERE c.root = ?1 LIMIT ?2)",
    )?;
    let mut limit = 16;
    loop {
        let mut up_to = |root: &str| count.query_row(params![root, limit], |row| row.get(0));
        let (in_a, in_b): (i64, i64) = (up_to(a)?, up_to(b)?);
        if in_a.min(in_b) < limit {
            return Ok(Some((in_a >= in_b, in_a.min(in_b))));
        }
        if limit == TOO_LARGE {
            return Ok(None);
        }
        limit *= 4;
    }
}

/// Make two groups of threads one, unless both are too large. The smaller one
/// moves, so that however many are joined, a message rarely does. Returns what
/// stands for `a` now, and how many messages moved.
fn join(tx: &Connection, a: String, b: String) -> Result<(String, i64)> {
    let (kept, gone, moved) = match at_least_as_large(tx, &a, &b)? {
        Some((true, moved)) => (a, b, moved),
        Some((false, moved)) => (b, a, moved),
        None => return Ok((a, 0)),
    };
    tx.prepare_cached("UPDATE conversation_threads SET root = ?1 WHERE root = ?2")?
        .execute([&kept, &gone])?;
    tx.prepare_cached(
        "INSERT OR REPLACE INTO conversation_threads(thread_id, root) VALUES(?1, ?2)",
    )?
    .execute([&gone, &kept])?;
    let moving = tx
        .prepare_cached("SELECT id, topic FROM conversations WHERE root = ?1 ORDER BY topic, part")?
        .query_map([&gone], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(i64, i64)>>>()?;
    for (id, topic) in moving {
        let topic = shared_topic(tx, &kept, topic)?;
        let same = current(tx, &kept, topic)?;
        match same {
            Some(same) if size(tx, same)? + size(tx, id)? <= MAX_MESSAGES as i64 => {
                tx.prepare_cached("DELETE FROM conversations WHERE id = ?1")?
                    .execute([id])?;
                tx.prepare_cached(
                    "UPDATE messages SET conversation_id = ?1 WHERE conversation_id = ?2",
                )?
                .execute([same, id])?;
            }
            _ => {
                tx.prepare_cached(&format!(
                    "UPDATE conversations SET root = ?1, topic = ?2, part = {NEXT_PART} WHERE id = ?3"
                ))?
                .execute(params![kept, topic, id])?;
            }
        }
    }
    Ok((kept, moved))
}

/// The first number that no conversation of a root and topic has.
const NEXT_PART: &str =
    "(SELECT COALESCE(MAX(part) + 1, 0) FROM conversations WHERE root = ?1 AND topic = ?2)";

/// The conversation of a root and topic that messages go to.
fn current(tx: &Connection, root: &str, topic: i64) -> Result<Option<i64>> {
    Ok(tx
        .prepare_cached(
            "SELECT id FROM conversations WHERE root = ?1 AND topic = ?2 ORDER BY part LIMIT 1",
        )?
        .query_row(params![root, topic], |row| row.get(0))
        .optional()?)
}

/// How many messages a conversation has, or [`MAX_MESSAGES`].
fn size(tx: &Connection, id: i64) -> Result<i64> {
    Ok(tx
        .prepare_cached(
            "SELECT COUNT(*) FROM (SELECT 1 FROM messages WHERE conversation_id = ?1 LIMIT ?2)",
        )?
        .query_row(params![id, MAX_MESSAGES as i64], |row| row.get(0))?)
}

/// A subject that says nothing, as of an encrypted message, belongs to the only
/// other one there is among these threads.
fn shared_topic(tx: &Connection, root: &str, topic: i64) -> Result<i64> {
    let topics = tx
        .prepare_cached("SELECT DISTINCT topic FROM conversations WHERE root = ?1 LIMIT 2")?
        .query_map([root], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    match topics[..] {
        [only] if topic == 0 => Ok(only),
        [0] => {
            tx.prepare_cached("UPDATE conversations SET topic = ?2 WHERE root = ?1")?
                .execute(params![root, topic])?;
            Ok(topic)
        }
        _ => Ok(topic),
    }
}

/// The conversation for a message of this date, a new one if needed.
fn place(tx: &Connection, root: &str, topic: i64, date: i64) -> Result<i64> {
    let topic = shared_topic(tx, root, topic)?;
    if let Some(id) = current(tx, root, topic)? {
        if size(tx, id)? < MAX_MESSAGES as i64 {
            return Ok(id);
        }
        // Full. What is newer begins the next one, and what is older goes to
        // the one before, as messages are sorted from the newest back.
        let oldest: i64 = tx
            .prepare_cached("SELECT MIN(internaldate) FROM messages WHERE conversation_id = ?1")?
            .query_row([id], |row| row.get(0))?;
        if date >= oldest {
            tx.prepare_cached(&format!(
                "UPDATE conversations SET part = {NEXT_PART} WHERE id = ?3"
            ))?
            .execute(params![root, topic, id])?;
            tx.prepare_cached("INSERT INTO conversations(root, topic, part) VALUES(?1, ?2, 0)")?
                .execute(params![root, topic])?;
            return Ok(tx.last_insert_rowid());
        }
        let last: i64 = tx
            .prepare_cached(
                "SELECT id FROM conversations WHERE root = ?1 AND topic = ?2
                 ORDER BY part DESC LIMIT 1",
            )?
            .query_row(params![root, topic], |row| row.get(0))?;
        if size(tx, last)? < MAX_MESSAGES as i64 {
            return Ok(last);
        }
    }
    tx.prepare_cached(&format!(
        "INSERT INTO conversations(root, topic, part) VALUES(?1, ?2, {NEXT_PART})"
    ))?
    .execute(params![root, topic])?;
    Ok(tx.last_insert_rowid())
}

/// Give the newest messages without a conversation one: what is new since the
/// last time, or the beginning of an account that never had any. Returns
/// whether that was all. Does not wait long for others who write: a list with
/// a few messages by themselves is better than none.
pub fn sort_new(root: &Path, domain: &str, localpart: &str, folder: &str) -> Result<bool> {
    let conn = Brief::new(imap_state::open_account(root, domain, localpart)?)?;
    // A file another program put there is a message only after this.
    reconcile_folder(&conn, root, domain, localpart, folder)?;
    let account = Account {
        root,
        domain,
        localpart,
    };
    if !any_unsorted(&conn)? {
        return Ok(true);
    }
    let deadline = Instant::now() + AT_ONCE_TIME;
    for batch in unsorted(&conn, Some(folder), AT_ONCE)?.chunks(BATCH) {
        sort(&conn, &account, batch, Some(deadline))?;
        if Instant::now() >= deadline {
            break;
        }
    }
    Ok(!any_unsorted(&conn)?)
}

/// Accounts that are sorted in the background, one batch each in turn.
#[derive(Default)]
struct Work {
    waiting: VecDeque<(PathBuf, String, String)>,
    known: HashSet<(PathBuf, String, String)>,
    running: bool,
}

static WORK: LazyLock<Mutex<Work>> = LazyLock::new(Default::default);

fn work() -> std::sync::MutexGuard<'static, Work> {
    WORK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sort the rest of an account in the background.
pub fn sort_later(root: &Path, domain: &str, localpart: &str) {
    let account = (
        root.to_path_buf(),
        domain.to_string(),
        localpart.to_string(),
    );
    let mut work = work();
    if work.known.insert(account.clone()) {
        work.waiting.push_back(account);
    }
    if !work.running {
        work.running = std::thread::Builder::new()
            .name("conversations".to_string())
            .spawn(sort_waiting)
            .is_ok();
    }
}

fn sort_waiting() {
    loop {
        let next = {
            let mut work = work();
            let next = work.waiting.pop_front();
            work.running = next.is_some();
            next
        };
        let Some(account) = next else {
            return;
        };
        let (root, domain, localpart) = &account;
        let result = std::panic::catch_unwind(|| sort_batch(root, domain, localpart))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("panicked")));
        let more = match result {
            Ok(sorted) => sorted > 0,
            // What is at the path now is another account.
            Err(error) if error.is::<Replaced>() => false,
            // Whoever looks at conversations next starts it again.
            Err(error) => {
                crate::structured_log!(
                    "warn", "storage", "conversations_postponed",
                    { "account": format!("{localpart}@{domain}"), "error": format!("{error:#}") }
                );
                false
            }
        };
        let mut work = work();
        if more {
            work.waiting.push_back(account);
        } else {
            work.known.remove(&account);
        }
        drop(work);
        // Time for others to write.
        std::thread::sleep(SLICE_GAP);
    }
}

/// Sort some more messages of an account, and return how many.
fn sort_batch(root: &Path, domain: &str, localpart: &str) -> Result<usize> {
    let database = imap_state::state_db_path(root, domain, localpart);
    // Not through `open_account`, which would create a deleted account again.
    if !database.is_file() {
        return Ok(0);
    }
    let conn = crate::sqlite_pool::connection(&database)?;
    let account = Account {
        root,
        domain,
        localpart,
    };
    let mut sorted = 0;
    let waiting = unsorted(&conn, None, 4 * BATCH)?;
    for batch in waiting.chunks(BATCH) {
        sorted += sort(&conn, &account, batch, None)?;
        std::thread::sleep(SLICE_GAP / 4);
    }
    Ok(sorted)
}

// ---------------------------------------------------------------------------
// Reading

/// What a row of a list says about a conversation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Conversation {
    pub id: i64,
    /// Messages that opening it shows, in this folder and others.
    pub count: usize,
    /// The From of who began and of those who wrote last, by date.
    pub people: Vec<String>,
    /// How many different senders there are.
    pub senders: usize,
    /// The messages in this folder, newest first, and those of them that are
    /// unread or starred.
    pub uids: Vec<u64>,
    pub unseen: Vec<u64>,
    pub flagged: Vec<u64>,
    /// Every flag that any in this folder has.
    pub flags: Vec<String>,
    /// Whether any in this folder has an attachment.
    pub has_attachment: bool,
}

/// Part of a folder, the conversation with the newest message first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationPage {
    /// Conversations in the whole folder.
    pub total: usize,
    /// The newest message in this folder of each. One that is not sorted yet
    /// has no conversation.
    pub rows: Vec<(Message, Option<Conversation>)>,
}

/// `limit` conversations of a folder from `offset`. With `alone`, only this
/// folder counts: it is shared, and nothing is said about others.
pub fn newest_conversations(
    account: (&Path, &str, &str),
    mailbox: &str,
    alone: bool,
    offset: usize,
    limit: usize,
) -> Result<(Folder, ConversationPage)> {
    let (root, domain, localpart) = account;
    let bound = |value: usize| i64::try_from(value).unwrap_or(i64::MAX);
    with_folder(root, domain, localpart, mailbox, |tx, folder| {
        let id = folder_id(tx, &folder.name)?.context("missing folder")?;
        let messages = read_messages(
            tx,
            &format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages WHERE folder_id = ?1 AND leads = 1
                 ORDER BY internaldate DESC, uid DESC LIMIT ?2 OFFSET ?3"
            ),
            params![id, bound(limit), bound(offset)],
            &mailbox_dir(root, domain, localpart, &folder.name)?,
        )?;
        let total = tx
            .prepare_cached("SELECT COUNT(*) FROM messages WHERE folder_id = ?1 AND leads = 1")?
            .query_row([id], |row| row.get::<_, i64>(0))? as usize;
        let rows = messages
            .into_iter()
            .map(|message| {
                let conversation = conversation_at(tx, id, message.uid)?
                    .map(|of| describe(tx, of, id, alone))
                    .transpose()?;
                Ok((message, conversation))
            })
            .collect::<Result<_>>()?;
        Ok(ConversationPage { total, rows })
    })
}

fn conversation_at(tx: &Connection, folder: i64, uid: u64) -> Result<Option<i64>> {
    let Ok(uid) = i64::try_from(uid) else {
        return Ok(None);
    };
    Ok(tx
        .prepare_cached("SELECT conversation_id FROM messages WHERE folder_id = ?1 AND uid = ?2")?
        .query_row(params![folder, uid], |row| row.get(0))
        .optional()?
        .flatten())
}

/// The part of a query that finds the messages of the conversation `?1` as seen
/// from the folder `?2`: with `?3` of that folder alone, otherwise of every
/// folder, except those that were thrown away. What arrived in the same second,
/// as in an import, goes by the date it was sent.
fn seen_from() -> String {
    format!(
        "FROM messages m JOIN folders f ON f.id = m.folder_id
         LEFT JOIN jmap_emails e ON e.email_id = m.email_id
         WHERE m.conversation_id = ?1 AND (m.folder_id = ?2 OR NOT (?3 OR {JUNK} OR {TRASH}))
         ORDER BY m.internaldate DESC, e.sent_at DESC, m.uid DESC LIMIT {}",
        2 * MAX_MESSAGES
    )
}

fn describe(tx: &Connection, id: i64, folder: i64, alone: bool) -> Result<Conversation> {
    let mut statement = tx.prepare_cached(&format!(
        "SELECT m.folder_id, m.uid, m.flags, f.name = 'Drafts', m.email_id,
                COALESCE(e.from_text, ''), COALESCE(e.has_attachment, 0), m.internaldate {}",
        seen_from()
    ))?;
    let mut rows = statement.query(params![id, folder, alone])?;
    let mut found = Conversation {
        id,
        ..Conversation::default()
    };
    let mut emails: HashSet<String> = HashSet::new();
    let mut all_flags = BTreeSet::new();
    // Each once, the latest first.
    let mut people: Vec<String> = Vec::new();
    let mut known: HashSet<String> = HashSet::new();
    let mut first = None;
    let mut here = Vec::new();
    while let Some(row) = rows.next()? {
        if row.get::<_, i64>(0)? == folder {
            let uid = row.get::<_, i64>(1)? as u64;
            let flags = flags_from_text(&row.get::<_, String>(2)?).unwrap_or_default();
            let has = |name| flags.iter().any(|flag| flag.eq_ignore_ascii_case(name));
            here.push((row.get::<_, i64>(7)?, uid));
            if !has("\\Seen") {
                found.unseen.push(uid);
            }
            if has("\\Flagged") {
                found.flagged.push(uid);
            }
            found.has_attachment |= row.get::<_, bool>(6)?;
            all_flags.extend(flags);
        }
        let new = emails.insert(row.get(4)?);
        let from: String = row.get(5)?;
        if new && !row.get::<_, bool>(3)? && !from.is_empty() {
            if known.insert(address_in(&from)) {
                people.push(from.clone());
            }
            first = Some(from);
        }
    }
    // In the order of the list, so that the one that stands for all is first.
    here.sort_unstable_by(|a, b| b.cmp(a));
    found.uids = here.into_iter().map(|(_, uid)| uid).collect();
    found.flags = all_flags.into_iter().collect();
    found.count = emails.len();
    found.senders = people.len();
    if let Some(first) = first {
        let starter = address_in(&first);
        people.retain(|one| address_in(one) != starter);
        people.truncate(PEOPLE - 1);
        people.push(first);
    }
    people.reverse();
    found.people = people;
    Ok(found)
}

/// What tells one sender from another: the address.
fn address_in(from: &str) -> String {
    let address = from.rsplit_once('<').map_or(from, |(_, address)| address);
    address.trim_end_matches('>').to_lowercase()
}

/// One message of an open conversation, as far as a folded line shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub folder: String,
    pub uidvalidity: u64,
    pub uid: u64,
    pub flags: Vec<String>,
    pub internaldate: i64,
    pub size: u64,
    pub from: String,
    /// Their beginning, as many people as anybody needs.
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub message_id: String,
    pub subject: String,
    pub preview: String,
    pub has_attachment: bool,
}

/// The conversation of a message, oldest message first: each email once, from
/// this folder if it is there. `None` when the message is not in the folder.
/// `alone` as in [`newest_conversations`].
pub fn conversation(
    account: (&Path, &str, &str),
    mailbox: &str,
    alone: bool,
    uid: u64,
) -> Result<(Folder, Option<Vec<Member>>)> {
    let (root, domain, localpart) = account;
    let columns = "f.name, f.uidvalidity, m.uid, m.flags, m.internaldate, m.size,
        COALESCE(e.from_text, ''), COALESCE(e.subject, ''), COALESCE(e.preview, ''),
        COALESCE(e.has_attachment, 0), m.email_id, e.sent_at,
        COALESCE(substr(e.to_text, 1, 2000), ''), COALESCE(substr(e.cc_text, 1, 2000), ''),
        COALESCE(substr(e.bcc_text, 1, 2000), ''), COALESCE(e.message_id, '')";
    with_folder(root, domain, localpart, mailbox, |tx, folder| {
        let id = folder_id(tx, &folder.name)?.context("missing folder")?;
        let Ok(uid) = i64::try_from(uid) else {
            return Ok(None);
        };
        let read = |row: &rusqlite::Row<'_>| {
            let flags = row.get::<_, String>(3)?;
            let member = Member {
                folder: row.get(0)?,
                uidvalidity: row.get::<_, i64>(1)? as u64,
                uid: row.get::<_, i64>(2)? as u64,
                flags: flags_from_text(&flags).unwrap_or_default(),
                internaldate: row.get(4)?,
                size: row.get::<_, i64>(5)? as u64,
                from: row.get(6)?,
                subject: row.get(7)?,
                preview: row.get(8)?,
                has_attachment: row.get(9)?,
                to: row.get(12)?,
                cc: row.get(13)?,
                bcc: row.get(14)?,
                message_id: row.get(15)?,
            };
            let sent_at: Option<i64> = row.get(11)?;
            Ok(((member, sent_at), row.get::<_, Option<String>>(10)?))
        };
        let asked = tx
            .prepare_cached(&format!(
                "SELECT {columns} FROM messages m JOIN folders f ON f.id = m.folder_id
                 LEFT JOIN jmap_emails e ON e.email_id = m.email_id
                 WHERE m.folder_id = ?1 AND m.uid = ?2"
            ))?
            .query_row(params![id, uid], read)
            .optional()?;
        let Some((asked, asked_email)) = asked else {
            return Ok(None);
        };
        let Some(of) = conversation_at(tx, id, asked.0.uid)? else {
            return Ok(Some(vec![asked.0]));
        };
        let mut members: Vec<(Member, Option<i64>)> = vec![asked];
        let mut places: HashMap<Option<String>, usize> = [(asked_email, 0)].into();
        let mut statement = tx.prepare_cached(&format!("SELECT {columns} {}", seen_from()))?;
        let mut rows = statement.query(params![of, id, alone])?;
        while let Some(row) = rows.next()? {
            let (member, email) = read(row)?;
            match places.get(&email) {
                // The one that was asked for stays.
                Some(0) => {}
                Some(&place) => {
                    if member.0.folder == folder.name && members[place].0.folder != folder.name {
                        members[place] = member;
                    }
                }
                None => {
                    places.insert(email, members.len());
                    members.push(member);
                }
            }
        }
        members.sort_by(|(a, a_sent), (b, b_sent)| {
            (a.internaldate, a_sent, &a.folder, a.uid).cmp(&(
                b.internaldate,
                b_sent,
                &b.folder,
                b.uid,
            ))
        });
        Ok(Some(
            members.into_iter().map(|(member, _)| member).collect(),
        ))
    })
}

#[cfg(test)]
#[path = "conversations_tests.rs"]
pub(crate) mod tests;
