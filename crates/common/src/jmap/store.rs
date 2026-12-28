//! JMAP state in each account's state database.
//!
//! - `jmap_changes` has one row per object that ever changed: its kind
//!   (`Email`, `Mailbox`, `Thread`, ...), the account-wide sequence number of
//!   its last change, of its creation, and of its last change other than its
//!   counts (Mailbox only), and whether it is destroyed. Triggers on the
//!   message and folder tables keep it current whatever changed the mailbox
//!   (IMAP, delivery, webmail, Sieve, Maildir reconciliation), so `/changes`
//!   needs no cooperation from those paths. The sequence number is the JMAP
//!   state string.
//! - `jmap_emails` indexes what JMAP needs about each email but IMAP does
//!   not store: its thread and the header fields queries filter and sort
//!   on. Emails are indexed lazily, at the start of each JMAP request.
//! - `jmap_thread_refs` maps every Message-ID seen to its thread. Mail that is
//!   only in Junk has no say about others: what it refers to is `unclaimed`
//!   until somebody takes it out of there.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::cancel;
use crate::conversations::JUNK;
use crate::imap_state;
use crate::jmap::{address, mime};
use crate::maildir::{mailbox_dir, message_path};
use crate::sqlite_pool::LargeCache;

/// Destroyed objects are remembered this long; older states cannot be
/// brought up to date and the client resynchronizes.
const TOMBSTONE_SECONDS: i64 = 60 * 24 * 60 * 60;
/// Characters of preview text kept per email (RFC 8621 allows up to 256).
pub const PREVIEW_CHARS: usize = 256;
/// References used per header of a message, as IMAP's THREAD does.
const MAX_REFERENCES: usize = 200;
/// No line of a message is longer (RFC 5322).
const MAX_REFERENCE_LENGTH: usize = 998;

/// SQL logging a change of `kind` for the object `id_expr` (an SQL
/// expression), as one statement pair. `created` and `destroyed` are SQL
/// boolean expressions; `counts_only` marks Mailbox changes that only
/// changed its counts.
fn log_sql(kind: &str, id_expr: &str, created: &str, destroyed: &str, counts_only: bool) -> String {
    format!(
        "UPDATE jmap_state SET seq = seq + 1 WHERE singleton = 1;
         INSERT INTO jmap_changes(kind, object_id, seq, created_seq, props_seq, destroyed, changed_at)
         SELECT '{kind}', {id_expr}, s.seq,
                CASE WHEN {created} THEN s.seq ELSE 0 END,
                CASE WHEN {counts_only} THEN 0 ELSE s.seq END,
                CASE WHEN {destroyed} THEN 1 ELSE 0 END,
                strftime('%s','now')
         FROM jmap_state s WHERE s.singleton = 1 AND {id_expr} IS NOT NULL
         ON CONFLICT(kind, object_id) DO UPDATE SET
             seq = excluded.seq,
             created_seq = CASE
                 WHEN excluded.created_seq != 0 AND jmap_changes.destroyed = 1
                     THEN excluded.created_seq
                 ELSE jmap_changes.created_seq END,
             props_seq = CASE WHEN {counts_only} THEN jmap_changes.props_seq
                 ELSE excluded.props_seq END,
             destroyed = excluded.destroyed,
             changed_at = excluded.changed_at;",
        counts_only = if counts_only { "1" } else { "0" },
    )
}

/// The MAILBOXID of a folder row id, as an SQL expression.
fn mailbox_of(folder_expr: &str) -> String {
    format!("(SELECT mailbox_id FROM folders WHERE id = {folder_expr})")
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS jmap_state(
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            seq INTEGER NOT NULL,
            min_seq INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO jmap_state(singleton, seq, min_seq) VALUES(1, 0, 0);
        CREATE TABLE IF NOT EXISTS jmap_changes(
            kind TEXT NOT NULL,
            object_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            created_seq INTEGER NOT NULL,
            props_seq INTEGER NOT NULL,
            destroyed INTEGER NOT NULL,
            changed_at INTEGER NOT NULL,
            PRIMARY KEY(kind, object_id)
        );
        CREATE INDEX IF NOT EXISTS idx_jmap_changes_seq ON jmap_changes(kind, seq);
        CREATE TABLE IF NOT EXISTS jmap_emails(
            email_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            received_at INTEGER NOT NULL,
            sent_at INTEGER,
            size INTEGER NOT NULL,
            subject TEXT NOT NULL,
            from_text TEXT NOT NULL,
            to_text TEXT NOT NULL,
            cc_text TEXT NOT NULL,
            bcc_text TEXT NOT NULL,
            preview TEXT NOT NULL,
            has_attachment INTEGER NOT NULL,
            message_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_jmap_emails_thread ON jmap_emails(thread_id);
        CREATE TABLE IF NOT EXISTS jmap_thread_refs(
            message_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS jmap_identities(
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            reply_to TEXT,
            bcc TEXT,
            text_signature TEXT NOT NULL,
            html_signature TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS jmap_submissions(
            id TEXT PRIMARY KEY,
            identity_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            thread_id TEXT NOT NULL,
            envelope TEXT NOT NULL,
            send_at INTEGER NOT NULL,
            delivery_status TEXT NOT NULL,
            undo_status TEXT NOT NULL DEFAULT 'final',
            hold_id TEXT
        );
        ",
    )?;
    // Scheduled sending (pending submissions) came after the table.
    imap_state::add_column_if_missing(
        conn,
        "jmap_submissions",
        "undo_status",
        "TEXT NOT NULL DEFAULT 'final'",
    )?;
    imap_state::add_column_if_missing(conn, "jmap_submissions", "hold_id", "TEXT")?;
    // The state up to which every email is indexed (see `index_new_emails`).
    // Before the first run it is -1, not 0: in a database that is older than
    // these tables, the state is still 0 while there are messages.
    imap_state::add_column_if_missing(
        conn,
        "jmap_state",
        "indexed_seq",
        "INTEGER NOT NULL DEFAULT -1",
    )?;
    imap_state::add_column_if_missing(
        conn,
        "jmap_emails",
        "unclaimed",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    let email_created = |row: &str| {
        format!(
            "NOT EXISTS (SELECT 1 FROM messages o WHERE o.email_id = {row}.email_id AND o.id != {row}.id)"
        )
    };
    let triggers = [
        (
            "jmap_message_inserted",
            "AFTER INSERT ON messages WHEN NEW.email_id IS NOT NULL",
            format!(
                "{}{}",
                log_sql("Email", "NEW.email_id", &email_created("NEW"), "0", false),
                log_sql("Mailbox", &mailbox_of("NEW.folder_id"), "0", "0", true)
            ),
        ),
        (
            // Rows inserted without an EMAILID get one right after.
            "jmap_message_id_assigned",
            "AFTER UPDATE OF email_id ON messages
             WHEN OLD.email_id IS NULL AND NEW.email_id IS NOT NULL",
            format!(
                "{}{}",
                log_sql("Email", "NEW.email_id", &email_created("NEW"), "0", false),
                log_sql("Mailbox", &mailbox_of("NEW.folder_id"), "0", "0", true)
            ),
        ),
        (
            "jmap_message_changed",
            "AFTER UPDATE OF flags, folder_id ON messages
             WHEN OLD.email_id IS NOT NULL
              AND (OLD.flags IS NOT NEW.flags OR OLD.folder_id != NEW.folder_id)",
            format!(
                "{}{}{}",
                log_sql("Email", "NEW.email_id", "0", "0", false),
                log_sql("Mailbox", &mailbox_of("NEW.folder_id"), "0", "0", true),
                log_sql("Mailbox", &mailbox_of("OLD.folder_id"), "0", "0", true)
            ),
        ),
        (
            "jmap_message_deleted",
            "AFTER DELETE ON messages WHEN OLD.email_id IS NOT NULL",
            format!(
                "{}{}
                 DELETE FROM jmap_emails WHERE email_id = OLD.email_id
                   AND NOT EXISTS (SELECT 1 FROM messages WHERE email_id = OLD.email_id);",
                log_sql(
                    "Email",
                    "OLD.email_id",
                    "0",
                    "NOT EXISTS (SELECT 1 FROM messages WHERE email_id = OLD.email_id)",
                    false
                ),
                log_sql("Mailbox", &mailbox_of("OLD.folder_id"), "0", "0", true)
            ),
        ),
        (
            "jmap_folder_inserted",
            "AFTER INSERT ON folders WHEN NEW.mailbox_id IS NOT NULL",
            log_sql("Mailbox", "NEW.mailbox_id", "1", "0", false),
        ),
        (
            "jmap_folder_id_assigned",
            "AFTER UPDATE OF mailbox_id ON folders
             WHEN OLD.mailbox_id IS NULL AND NEW.mailbox_id IS NOT NULL",
            log_sql("Mailbox", "NEW.mailbox_id", "1", "0", false),
        ),
        (
            "jmap_folder_changed",
            "AFTER UPDATE OF name, special_use ON folders
             WHEN OLD.name IS NOT NEW.name OR OLD.special_use IS NOT NEW.special_use",
            log_sql("Mailbox", "NEW.mailbox_id", "0", "0", false),
        ),
        (
            "jmap_folder_deleted",
            "AFTER DELETE ON folders WHEN OLD.mailbox_id IS NOT NULL",
            log_sql("Mailbox", "OLD.mailbox_id", "0", "1", false),
        ),
        (
            "jmap_subscribed",
            "AFTER INSERT ON subscriptions",
            log_sql(
                "Mailbox",
                "(SELECT mailbox_id FROM folders WHERE name = NEW.name)",
                "0",
                "0",
                false,
            ),
        ),
        (
            "jmap_unsubscribed",
            "AFTER DELETE ON subscriptions",
            log_sql(
                "Mailbox",
                "(SELECT mailbox_id FROM folders WHERE name = OLD.name)",
                "0",
                "0",
                false,
            ),
        ),
        (
            "jmap_thread_member_added",
            "AFTER INSERT ON jmap_emails",
            log_sql(
                "Thread",
                "NEW.thread_id",
                "NOT EXISTS (SELECT 1 FROM jmap_emails WHERE thread_id = NEW.thread_id
                             AND email_id != NEW.email_id)",
                "0",
                false,
            ),
        ),
        (
            "jmap_thread_member_removed",
            "AFTER DELETE ON jmap_emails",
            log_sql(
                "Thread",
                "OLD.thread_id",
                "0",
                "NOT EXISTS (SELECT 1 FROM jmap_emails WHERE thread_id = OLD.thread_id)",
                false,
            ),
        ),
    ];
    for (name, when, body) in triggers {
        conn.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS {name} {when} BEGIN {body} END;"
        ))?;
    }
    Ok(())
}

/// Record a change made by JMAP itself (identities, submissions).
pub fn log_change(
    conn: &Connection,
    kind: &str,
    id: &str,
    created: bool,
    destroyed: bool,
) -> Result<()> {
    let sql = log_sql(
        kind,
        "?1",
        if created { "1" } else { "0" },
        if destroyed { "1" } else { "0" },
        false,
    );
    // One savepoint, so the row gets the sequence number this call took
    // even when another writer bumps it meanwhile.
    conn.execute_batch("SAVEPOINT jmap_log_change")?;
    let logged = (|| -> Result<()> {
        for statement in sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if statement.contains("?1") {
                conn.execute(statement, params![id])?;
            } else {
                conn.execute(statement, [])?;
            }
        }
        Ok(())
    })();
    match logged {
        Ok(()) => conn.execute_batch("RELEASE jmap_log_change")?,
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK TO jmap_log_change; RELEASE jmap_log_change");
            return Err(error);
        }
    }
    Ok(())
}

/// The current state (sequence number).
pub fn state(conn: &Connection) -> Result<u64> {
    Ok(conn.query_row(
        "SELECT seq FROM jmap_state WHERE singleton = 1",
        [],
        |row| row.get::<_, i64>(0),
    )? as u64)
}

thread_local! {
    /// The database whose steps are counted, and how many there were.
    static OWN_STEPS: RefCell<Option<(String, u64)>> = const { RefCell::new(None) };
}

/// Count the steps this thread moves the state of `conn`'s account by, until
/// [`own_steps`] asks. When the state has moved by as many, nobody else changed
/// anything: the change log alone cannot tell, as it has only the last change
/// of each object.
pub fn count_own_steps(conn: &Connection) {
    let counted = conn.path().map(|path| (path.to_string(), 0));
    OWN_STEPS.with(|own| *own.borrow_mut() = counted);
}

/// The steps since [`count_own_steps`]. What a call did without being counted
/// looks like somebody else's.
pub fn own_steps() -> u64 {
    let counted = OWN_STEPS.with(|own| own.borrow_mut().take());
    counted.map_or(0, |(_, steps)| steps)
}

/// A write transaction whose steps are counted, if this thread counts.
pub(crate) struct Counted {
    since: Option<u64>,
}

impl Counted {
    pub fn begin(tx: &Transaction<'_>) -> Result<Self> {
        let counts = OWN_STEPS.with(|own| {
            let own = own.borrow();
            own.as_ref()
                .is_some_and(|(path, _)| Some(path.as_str()) == tx.path())
        });
        let since = counts.then(|| state(tx)).transpose()?;
        Ok(Self { since })
    }

    pub fn commit(self, tx: Transaction<'_>) -> Result<()> {
        let made = match self.since {
            Some(since) => state(&tx)?.saturating_sub(since),
            None => 0,
        };
        tx.commit()?;
        OWN_STEPS.with(|own| {
            if let Some((_, steps)) = own.borrow_mut().as_mut() {
                *steps += made;
            }
        });
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Changes {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub destroyed: Vec<String>,
    /// Whether every updated object changed only its counts (Mailbox).
    pub counts_only: bool,
    /// The state the lists bring the client to.
    pub new_state: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangesError {
    /// The state is from before the oldest change still remembered, or
    /// from the future.
    CannotCalculate,
}

/// What changed for `kind` since `since`, at most `max` objects (the oldest
/// changes first, so `has_more` can continue from `new_state`).
pub fn changes(
    conn: &Connection,
    kind: &str,
    since: u64,
    max: Option<usize>,
) -> Result<std::result::Result<Changes, ChangesError>> {
    let (current, min_seq): (i64, i64) = conn.query_row(
        "SELECT seq, min_seq FROM jmap_state WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if since as i64 > current || (since as i64) < min_seq {
        return Ok(Err(ChangesError::CannotCalculate));
    }
    let mut statement = conn.prepare(
        "SELECT object_id, seq, created_seq, props_seq, destroyed FROM jmap_changes
         WHERE kind = ?1 AND seq > ?2 ORDER BY seq",
    )?;
    let rows = statement
        .query_map(params![kind, since as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)? != 0,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Changes {
        counts_only: true,
        new_state: current as u64,
        ..Default::default()
    };
    let limit = max.unwrap_or(usize::MAX);
    let mut taken = 0;
    for (index, (id, seq, created_seq, props_seq, destroyed)) in rows.iter().enumerate() {
        let existed_before = *created_seq <= since as i64;
        if taken == limit {
            out.has_more = true;
            out.new_state = rows[index - 1].1 as u64;
            break;
        }
        // Objects that changed several times in a row share one sequence
        // number per change, so a cut never splits one object's changes.
        let _ = seq;
        match (existed_before, *destroyed) {
            (true, true) => out.destroyed.push(id.clone()),
            (false, true) => continue,
            (false, false) => out.created.push(id.clone()),
            (true, false) => {
                if *props_seq > since as i64 {
                    out.counts_only = false;
                }
                out.updated.push(id.clone());
            }
        }
        taken += 1;
    }
    if out.updated.is_empty() {
        out.counts_only = false;
    }
    Ok(Ok(out))
}

/// Forget destroyed objects older than the tombstone period. States from
/// before the newest forgotten change can no longer be updated.
pub fn prune(conn: &Connection) -> Result<()> {
    let cutoff = chrono::Utc::now().timestamp() - TOMBSTONE_SECONDS;
    let newest_forgotten: Option<i64> = conn.query_row(
        "SELECT MAX(seq) FROM jmap_changes WHERE destroyed = 1 AND changed_at < ?1",
        params![cutoff],
        |row| row.get(0),
    )?;
    if let Some(seq) = newest_forgotten {
        conn.execute(
            "DELETE FROM jmap_changes WHERE destroyed = 1 AND seq <= ?1",
            params![seq],
        )?;
        conn.execute(
            "UPDATE jmap_state SET min_seq = MAX(min_seq, ?1) WHERE singleton = 1",
            params![seq],
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Synchronizing and indexing

/// Bring the account's database up to date for a JMAP request: reconcile
/// every folder with its Maildir and index new emails.
pub fn sync_account(maildir_root: &Path, domain: &str, localpart: &str) -> Result<()> {
    let conn = imap_state::open_account(maildir_root, domain, localpart)?;
    let names = {
        let mut statement = conn.prepare("SELECT name FROM folders")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for name in names {
        match crate::folder_sync::reconcile_folder(&conn, maildir_root, domain, localpart, &name) {
            // Another session deleted or renamed it meanwhile.
            Err(error) if error.is::<imap_state::FolderMissing>() => {}
            result => result?,
        }
    }
    index_new_emails(&conn, maildir_root, domain, localpart)?;
    Ok(())
}

/// What indexing learns from a message.
#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub sent_at: Option<i64>,
    pub subject: String,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub preview: String,
    pub has_attachment: bool,
    pub message_id: Option<String>,
    /// Message-IDs this message refers to (In-Reply-To, then References).
    pub refs: Vec<String>,
}

fn address_text(value: Option<&String>) -> String {
    value
        .map(|value| {
            address::parse(&mime::unfold(value))
                .iter()
                .map(|address| match &address.name {
                    Some(name) => format!("{name} <{}>", address.email),
                    None => address.email.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

pub fn summarize(message: &[u8]) -> Summary {
    let root = mime::parse(message);
    let headers = mime::header_map(&root.headers);
    let lists = mime::body_lists(&root);
    let mut refs = Vec::new();
    for name in ["in-reply-to", "references"] {
        let ids = headers
            .get(name)
            .and_then(|value| mime::as_message_ids(value))
            .unwrap_or_default();
        // The nearest ancestors come last.
        for id in ids.iter().skip(ids.len().saturating_sub(MAX_REFERENCES)) {
            if id.len() <= MAX_REFERENCE_LENGTH && !refs.contains(id) {
                refs.push(id.clone());
            }
        }
    }
    Summary {
        sent_at: headers
            .get("date")
            .and_then(|value| mime::parse_date(value))
            .map(|date| date.timestamp()),
        subject: headers
            .get("subject")
            .map(|value| mime::as_text(value))
            .unwrap_or_default(),
        from: address_text(headers.get("from")),
        to: address_text(headers.get("to")),
        cc: address_text(headers.get("cc")),
        bcc: address_text(headers.get("bcc")),
        preview: mime::preview(message, &root, &lists, PREVIEW_CHARS),
        has_attachment: mime::has_attachment(&root, &lists),
        message_id: headers
            .get("message-id")
            .and_then(|value| mime::as_message_ids(value))
            .and_then(|ids| ids.into_iter().next()),
        refs,
    }
}

fn new_thread_id() -> String {
    format!("T{:024x}", rand::random::<u128>() >> 32)
}

/// Index one email: it joins the thread of any message it refers to or that
/// refers to it. Nothing changes when it is indexed already.
pub(crate) fn index_email(
    tx: &Connection,
    email_id: &str,
    received_at: i64,
    size: i64,
    summary: &Summary,
) -> Result<()> {
    let junk = tx
        .prepare_cached(&format!("SELECT {}", only_in_junk("?1")))?
        .query_row([email_id], |row| row.get::<_, Option<bool>>(0))?
        .unwrap_or(false);
    let ids = summary.message_id.iter().chain(&summary.refs);
    // One that was in Junk has a thread already, and keeps it.
    let mut thread_id = tx
        .prepare_cached("SELECT thread_id FROM jmap_emails WHERE email_id = ?1")?
        .query_row([email_id], |row| row.get(0))
        .optional()?;
    for id in ids.clone() {
        if thread_id.is_some() {
            break;
        }
        thread_id = thread_of_reference(tx, id)?;
    }
    let thread_id = thread_id.unwrap_or_else(new_thread_id);
    let mut refer = tx.prepare_cached(
        "INSERT OR IGNORE INTO jmap_thread_refs(message_id, thread_id) VALUES(?1, ?2)",
    )?;
    let claimed = if junk {
        summary.message_id.iter().count()
    } else {
        usize::MAX
    };
    for id in ids.take(claimed) {
        refer.execute(params![id, thread_id])?;
    }
    tx.prepare_cached(
        "INSERT INTO jmap_emails(email_id, thread_id, received_at, sent_at, size, subject,
             from_text, to_text, cc_text, bcc_text, preview, has_attachment, message_id, unclaimed)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(email_id) DO UPDATE SET unclaimed = excluded.unclaimed
             WHERE unclaimed != excluded.unclaimed",
    )?
    .execute(params![
        email_id,
        thread_id,
        received_at,
        summary.sent_at,
        size,
        summary.subject,
        summary.from,
        summary.to,
        summary.cc,
        summary.bcc,
        summary.preview,
        summary.has_attachment,
        summary.message_id,
        junk && !summary.refs.is_empty(),
    ])?;
    Ok(())
}

/// SQL for whether all copies of an email are in Junk; null when there is none.
fn only_in_junk(email_id: &str) -> String {
    format!(
        "(SELECT MIN({JUNK}) FROM messages o JOIN folders f ON f.id = o.folder_id
          WHERE o.email_id = {email_id})"
    )
}

/// The thread of the messages that have or name this Message-ID.
pub(crate) fn thread_of_reference(conn: &Connection, message_id: &str) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT thread_id FROM jmap_thread_refs WHERE message_id = ?1")?
        .query_row([message_id], |row| row.get(0))
        .optional()?)
}

/// Index every email without an index row.
fn index_new_emails(
    conn: &Connection,
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
) -> Result<()> {
    // Every new message moves the state (the triggers in `ensure_schema`), so
    // when it is where the last run left it there is nothing to look for.
    // Push connections call this every few seconds. The state is read before
    // the messages: one that arrives in between is indexed now and looked at
    // once more next time, never skipped.
    let (seq, indexed): (i64, i64) = conn
        .prepare_cached("SELECT seq, indexed_seq FROM jmap_state WHERE singleton = 1")?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    if seq == indexed {
        return Ok(());
    }
    let pending = {
        // Emails that changed since then; at first, all (messages from before
        // the triggers existed are in no change record).
        let candidates = if indexed < 0 {
            "messages m"
        } else {
            "jmap_changes c CROSS JOIN messages m ON m.email_id = c.object_id
               AND c.kind = 'Email' AND c.seq > ?1 AND c.destroyed = 0"
        };
        let mut statement = conn.prepare(&format!(
            "SELECT m.email_id, f.name, m.subdir, m.filename, MIN(m.internaldate), m.size
             FROM {candidates} JOIN folders f ON f.id = m.folder_id
             WHERE m.email_id IS NOT NULL AND ?1 >= -1
               AND NOT EXISTS (SELECT 1 FROM jmap_emails e WHERE e.email_id = m.email_id
                               AND NOT (e.unclaimed AND {} = 0))
             GROUP BY m.email_id",
            only_in_junk("e.email_id")
        ))?;
        statement
            .query_map(params![indexed], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for chunk in pending.chunks(200) {
        let summaries = chunk
            .iter()
            .map(|(_, folder, subdir, filename, _, _)| {
                mailbox_dir(maildir_root, domain, localpart, folder)
                    .and_then(|dir| message_path(&dir, subdir, filename))
                    .ok()
                    .and_then(|path| crate::maildir::read_message_file(&path).ok())
                    .map(|data| summarize(&data))
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        // Immediate, because it reads before it writes.
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let counted = Counted::begin(&tx)?;
        for ((email_id, _, _, _, received_at, size), summary) in chunk.iter().zip(summaries) {
            index_email(&tx, email_id, *received_at, *size, &summary)?;
        }
        counted.commit(tx)?;
    }
    conn.execute(
        "UPDATE jmap_state SET indexed_seq = MAX(indexed_seq, ?1) WHERE singleton = 1",
        params![seq],
    )?;
    prune(conn)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Reading

/// A mailbox as JMAP needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxRow {
    pub mailbox_id: String,
    /// The full IMAP name, `/`-separated.
    pub name: String,
    pub special_use: Option<String>,
    pub subscribed: bool,
    pub total_emails: u64,
    pub unread_emails: u64,
    pub total_threads: u64,
    pub unread_threads: u64,
}

/// Every mailbox, with its counts.
pub fn mailboxes(conn: &Connection) -> Result<Vec<MailboxRow>> {
    let _snapshot = snapshot(conn)?;
    let mut rows = folder_mailboxes(conn)?;
    let mut counts = mailbox_counts(conn)?;
    for (folder_id, row) in &mut rows {
        let counts = counts.remove(folder_id).unwrap_or_default();
        row.total_emails = counts.emails;
        row.unread_emails = counts.unread_emails;
        row.total_threads = counts.threads;
        row.unread_threads = counts.unread_threads;
    }
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

/// Every mailbox, with all counts left at zero: counting is most of the work.
pub fn mailboxes_without_counts(conn: &Connection) -> Result<Vec<MailboxRow>> {
    let rows = folder_mailboxes(conn)?;
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

/// [`mailboxes_without_counts`], each with its folder's row id.
fn folder_mailboxes(conn: &Connection) -> Result<Vec<(i64, MailboxRow)>> {
    conn.prepare_cached(
        "SELECT f.id, f.name, f.special_use, f.mailbox_id,
                EXISTS(SELECT 1 FROM subscriptions s WHERE s.name = f.name)
         FROM folders f WHERE f.mailbox_id IS NOT NULL ORDER BY f.name",
    )?
    .query_map([], |row| {
        Ok((
            row.get(0)?,
            MailboxRow {
                name: row.get(1)?,
                special_use: row.get(2)?,
                mailbox_id: row.get(3)?,
                subscribed: row.get(4)?,
                total_emails: 0,
                unread_emails: 0,
                total_threads: 0,
                unread_threads: 0,
            },
        ))
    })?
    .collect::<rusqlite::Result<_>>()
    .map_err(Into::into)
}

#[derive(Default)]
struct MailboxCounts {
    emails: u64,
    unread_emails: u64,
    threads: u64,
    unread_threads: u64,
}

/// Distinct emails and threads per folder. This looks at every message, but
/// only in indexes that hold just what is counted. An email that is not
/// indexed yet counts as a thread of its own.
fn mailbox_counts(conn: &Connection) -> Result<HashMap<i64, MailboxCounts>> {
    let mut counts: HashMap<i64, MailboxCounts> = HashMap::new();
    // Threads get small numbers: hashing and comparing those is much cheaper
    // than the ids, and each thread turns up once per email.
    let mut numbers: HashMap<String, usize> = HashMap::new();
    let mut threads: HashMap<String, usize> = HashMap::new();
    let mut statement = conn.prepare_cached("SELECT email_id, thread_id FROM jmap_emails")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let next = numbers.len();
        let number = *numbers.entry(row.get(1)?).or_insert(next);
        threads.insert(row.get(0)?, number);
    }
    let mut count = |sql: &str, add: fn(&mut MailboxCounts, bool, bool)| -> Result<()> {
        let mut seen: HashSet<(i64, usize)> = HashSet::new();
        let mut last: Option<(i64, String)> = None;
        let mut statement = conn.prepare_cached(sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let (email, folder): (String, i64) = (row.get(0)?, row.get(1)?);
            let next = numbers.len();
            let number = match threads.get(&email) {
                Some(number) => *number,
                None => *numbers.entry(email.clone()).or_insert(next),
            };
            // Copies of an email in one folder follow each other.
            let copy = Some((folder, email));
            let entry = counts.entry(folder).or_default();
            add(entry, copy != last, seen.insert((folder, number)));
            last = copy;
        }
        Ok(())
    };
    count(
        "SELECT email_id, folder_id FROM messages WHERE email_id IS NOT NULL
         ORDER BY email_id, folder_id",
        |counts, email, thread| {
            counts.emails += u64::from(email);
            counts.threads += u64::from(thread);
        },
    )?;
    count(
        &format!(
            "SELECT email_id, folder_id FROM messages
             WHERE email_id IS NOT NULL AND {} ORDER BY folder_id, email_id",
            crate::folder_view::unseen("")
        ),
        |counts, email, thread| {
            counts.unread_emails += u64::from(email);
            counts.unread_threads += u64::from(thread);
        },
    )?;
    Ok(counts)
}

/// One stored copy of an email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    pub mailbox_id: String,
    pub folder: String,
    pub uid: u64,
    pub flags: Vec<String>,
    pub path: PathBuf,
}

/// An email: its copies and its index row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailRow {
    pub email_id: String,
    pub thread_id: String,
    pub received_at: i64,
    pub sent_at: Option<i64>,
    pub size: u64,
    pub subject: String,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub preview: String,
    pub has_attachment: bool,
    pub copies: Vec<Copy>,
}

impl EmailRow {
    /// The union of the copies' flags (a keyword set on any copy counts).
    pub fn flags(&self) -> Vec<String> {
        let mut flags: Vec<String> = Vec::new();
        for copy in &self.copies {
            for flag in &copy.flags {
                if !flags.iter().any(|known| known.eq_ignore_ascii_case(flag)) {
                    flags.push(flag.clone());
                }
            }
        }
        flags
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.copies.iter().any(|copy| {
            copy.flags
                .iter()
                .any(|known| known.eq_ignore_ascii_case(flag))
        })
    }
}

/// A read transaction, unless the connection is in one already: what several
/// statements read then fits together. While it is open, nobody can commit, so
/// it must not be held while reading message files.
pub fn snapshot(conn: &Connection) -> Result<Option<Transaction<'_>>> {
    Ok(match conn.is_autocommit() {
        true => Some(conn.unchecked_transaction()?),
        false => None,
    })
}

/// The indexed emails among `ids`, by ascending id.
pub fn emails(
    conn: &Connection,
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    ids: &[String],
) -> Result<Vec<EmailRow>> {
    let ids = ids.iter().collect::<BTreeSet<_>>();
    let _snapshot = snapshot(conn)?;
    let mut statement = conn.prepare_cached(
        "SELECT e.email_id, e.thread_id, e.received_at, e.sent_at, e.size, e.subject, e.from_text,
                e.to_text, e.cc_text, e.bcc_text, e.preview, e.has_attachment,
                f.mailbox_id, f.name, m.uid, m.flags, m.subdir, m.filename
         FROM jmap_emails e
         JOIN messages m ON m.email_id = e.email_id
         JOIN folders f ON f.id = m.folder_id
         WHERE e.email_id = ?1
         ORDER BY f.name",
    )?;
    let mut out: Vec<EmailRow> = Vec::new();
    let mut dirs: HashMap<String, PathBuf> = HashMap::new();
    for id in ids {
        let mut email: Option<EmailRow> = None;
        let mut rows = statement.query(params![id])?;
        while let Some(row) = rows.next()? {
            let folder: String = row.get(13)?;
            let dir = match dirs.get(&folder) {
                Some(dir) => dir.clone(),
                None => {
                    let dir = mailbox_dir(maildir_root, domain, localpart, &folder)?;
                    dirs.insert(folder.clone(), dir.clone());
                    dir
                }
            };
            let copy = Copy {
                mailbox_id: row.get(12)?,
                uid: row.get::<_, i64>(14)? as u64,
                flags: imap_state::flags_from_text(&row.get::<_, String>(15)?)?,
                path: message_path(&dir, &row.get::<_, String>(16)?, &row.get::<_, String>(17)?)?,
                folder,
            };
            match &mut email {
                Some(email) => email.copies.push(copy),
                None => {
                    email = Some(EmailRow {
                        email_id: row.get(0)?,
                        thread_id: row.get(1)?,
                        received_at: row.get(2)?,
                        sent_at: row.get(3)?,
                        size: row.get::<_, i64>(4)? as u64,
                        subject: row.get(5)?,
                        from: row.get(6)?,
                        to: row.get(7)?,
                        cc: row.get(8)?,
                        bcc: row.get(9)?,
                        preview: row.get(10)?,
                        has_attachment: row.get::<_, i64>(11)? != 0,
                        copies: vec![copy],
                    });
                }
            }
        }
        out.extend(email);
    }
    Ok(out)
}

/// What a query looks at to decide whether an email belongs in its result,
/// and where. The header fields and the copies are only there when asked for:
/// they are most of the cost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidate {
    pub email_id: String,
    pub thread_id: String,
    pub received_at: i64,
    pub sent_at: Option<i64>,
    pub size: u64,
    pub has_attachment: bool,
    pub subject: String,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    /// MAILBOXID and flags of each copy the user may read.
    pub copies: Vec<(String, Vec<String>)>,
}

impl Candidate {
    pub fn has_flag(&self, flag: &str) -> bool {
        self.copies
            .iter()
            .flat_map(|(_, flags)| flags)
            .any(|known| known.eq_ignore_ascii_case(flag))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivedOrder {
    NewestFirst,
    OldestFirst,
}

/// Which emails a query has to look at, and how much of them.
pub struct Scan<'a> {
    /// Only emails with a copy in the mailbox with this id.
    pub mailbox: Option<&'a str>,
    /// Only emails without `\Seen` in `mailbox`. An unread email has it on
    /// none of its copies, so this only leaves out what cannot be one.
    pub unseen: bool,
    /// Whether the user may read the mailbox with this id.
    pub reads: &'a dyn Fn(&str) -> bool,
    pub order: ReceivedOrder,
    pub fields: bool,
    pub copies: bool,
}

/// A folder is read as a whole and sorted when it holds less than this part of
/// the account's messages. Otherwise the account's emails are walked in order,
/// skipping those in other folders, which can stop early.
const SMALL_FOLDER: i64 = 20;

/// The page cache during a [`scan`], in KiB. A scan goes through the emails by
/// date and looks each up in the index of messages, which has them in random
/// order: with less cache than that index needs, nearly every lookup reads a
/// page.
const SCAN_CACHE_KIB: i64 = 16_000;

/// Show `visit` the emails of a scan until it returns `false`, ordered by the
/// time received and then by ascending id. Everything it is shown is from one
/// snapshot; see [`snapshot`] for what it must not do. It ends with an error
/// when the request it is for is given up (see [`cancel`]).
pub fn scan(
    conn: &Connection,
    scan: &Scan<'_>,
    mut visit: impl FnMut(Candidate) -> Result<bool>,
) -> Result<()> {
    let _cache = LargeCache::new(conn, SCAN_CACHE_KIB)?;
    // Dropped the other way round: were the request given up while the snapshot
    // is closed, that would be what is stopped, and the snapshot stay open.
    let _snapshot = snapshot(conn)?;
    let running = cancel::stoppable(conn)?;
    let folders = conn
        .prepare_cached("SELECT id, mailbox_id, message_count, unseen_count FROM folders")?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let all: i64 = folders.iter().map(|(_, _, messages, _)| messages).sum();
    let mut readable = HashMap::new();
    let (mut wanted, mut expected) = (Vec::new(), 0);
    for (id, mailbox_id, messages, unseen) in folders {
        let Some(mailbox_id) = mailbox_id.filter(|id| (scan.reads)(id)) else {
            continue;
        };
        if scan.mailbox.is_none_or(|wanted| wanted == mailbox_id) {
            wanted.push(id.to_string());
            expected = if scan.unseen { unseen } else { messages };
        }
        readable.insert(id, mailbox_id);
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let wanted = wanted.join(", ");
    let fields = match scan.fields {
        true => {
            ", e.sent_at, e.size, e.has_attachment, e.subject, e.from_text, e.to_text,
               e.cc_text, e.bcc_text"
        }
        false => "",
    };
    let direction = match scan.order {
        ReceivedOrder::NewestFirst => "DESC",
        ReceivedOrder::OldestFirst => "ASC",
    };
    let from = if scan.mailbox.is_some() && expected.saturating_mul(SMALL_FOLDER) < all {
        let unseen = match scan.unseen {
            true => format!("AND {}", crate::folder_view::unseen("")),
            false => String::new(),
        };
        format!(
            "(SELECT DISTINCT email_id FROM messages WHERE folder_id = {wanted} {unseen}) m
             CROSS JOIN jmap_emails e ON e.email_id = m.email_id"
        )
    } else {
        // The `+` keeps SQLite from looking for the email among the messages of
        // the folder, all of them for every email. It prefers an index on the
        // folder to one on emails alone, which is all that an account has for a
        // while after an upgrade (see `state_indexes`).
        format!(
            "jmap_emails e WHERE EXISTS (SELECT 1 FROM messages m
                 WHERE m.email_id = e.email_id AND +m.folder_id IN ({wanted}))"
        )
    };
    let mut statement = conn.prepare(&format!(
        "SELECT e.email_id, e.thread_id, e.received_at {fields} FROM {from}
         ORDER BY e.received_at {direction}, e.email_id"
    ))?;
    let mut copies =
        conn.prepare_cached("SELECT folder_id, flags FROM messages WHERE email_id = ?1")?;
    // The first row can take long, when all of them have to be sorted.
    running.check()?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        running.check()?;
        let mut candidate = Candidate {
            email_id: row.get(0)?,
            thread_id: row.get(1)?,
            received_at: row.get(2)?,
            ..Default::default()
        };
        if scan.fields {
            candidate.sent_at = row.get(3)?;
            candidate.size = row.get::<_, i64>(4)? as u64;
            candidate.has_attachment = row.get::<_, i64>(5)? != 0;
            candidate.subject = row.get(6)?;
            candidate.from = row.get(7)?;
            candidate.to = row.get(8)?;
            candidate.cc = row.get(9)?;
            candidate.bcc = row.get(10)?;
        }
        if scan.copies {
            let mut found = copies.query(params![candidate.email_id])?;
            while let Some(copy) = found.next()? {
                if let Some(mailbox_id) = readable.get(&copy.get::<_, i64>(0)?) {
                    let flags = imap_state::flags_from_text(&copy.get::<_, String>(1)?)?;
                    candidate.copies.push((mailbox_id.clone(), flags));
                }
            }
        }
        if !visit(candidate)? {
            break;
        }
    }
    Ok(())
}

/// How many emails a [`scan`] of a mailbox would show.
pub fn count_in_mailbox(conn: &Connection, mailbox_id: &str) -> Result<usize> {
    // Emails that arrived since the last indexing are in no scan yet.
    let all_indexed: bool = conn
        .prepare_cached(
            "SELECT s.indexed_seq >= 0 AND NOT EXISTS (
                 SELECT 1 FROM jmap_changes c
                 WHERE c.kind = 'Email' AND c.seq > s.indexed_seq AND c.destroyed = 0
                   AND NOT EXISTS (SELECT 1 FROM jmap_emails e WHERE e.email_id = c.object_id))
             FROM jmap_state s WHERE s.singleton = 1",
        )?
        .query_row([], |row| row.get(0))?;
    let indexed = match all_indexed {
        true => "",
        false => "AND EXISTS (SELECT 1 FROM jmap_emails e WHERE e.email_id = m.email_id)",
    };
    // The `+` keeps SQLite from reading the folder's rows, in any order, when
    // the index on both columns has them by email already.
    let count: i64 = conn
        .prepare_cached(&format!(
            "SELECT COUNT(DISTINCT m.email_id) FROM messages m
             WHERE +m.folder_id = (SELECT id FROM folders WHERE mailbox_id = ?1) {indexed}"
        ))?
        .query_row(params![mailbox_id], |row| row.get(0))?;
    Ok(count as usize)
}

/// The email ids of each requested thread, oldest first.
pub fn threads(conn: &Connection, ids: &[String]) -> Result<HashMap<String, Vec<String>>> {
    let mut statement = conn.prepare(
        "SELECT email_id FROM jmap_emails WHERE thread_id = ?1
           AND EXISTS (SELECT 1 FROM messages m WHERE m.email_id = jmap_emails.email_id)
         ORDER BY received_at, email_id",
    )?;
    let mut out = HashMap::new();
    for id in ids {
        let emails = statement
            .query_map(params![id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !emails.is_empty() {
            out.insert(id.clone(), emails);
        }
    }
    Ok(out)
}

/// The EMAILID of the message `uid` in `folder`.
pub fn email_id_at(conn: &Connection, folder: &str, uid: u64) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT m.email_id FROM messages m JOIN folders f ON f.id = m.folder_id
             WHERE f.name = ?1 AND m.uid = ?2",
            params![folder, uid as i64],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// The JMAP thread of each of `email_ids`, indexing new emails first.
/// IMAP reports these as THREADID (RFC 8474).
pub fn thread_ids(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    email_ids: &[String],
) -> Result<HashMap<String, String>> {
    let conn = open(maildir_root, domain, localpart)?;
    index_new_emails(&conn, maildir_root, domain, localpart)?;
    let mut statement = conn.prepare("SELECT thread_id FROM jmap_emails WHERE email_id = ?1")?;
    let mut out = HashMap::new();
    for id in email_ids {
        if let Some(thread) = statement
            .query_row(params![id], |row| row.get::<_, String>(0))
            .optional()?
        {
            out.insert(id.clone(), thread);
        }
    }
    Ok(out)
}

/// The EMAILIDs in thread `thread_id`, indexing new emails first.
pub fn thread_members(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    thread_id: &str,
) -> Result<Vec<String>> {
    let conn = open(maildir_root, domain, localpart)?;
    index_new_emails(&conn, maildir_root, domain, localpart)?;
    Ok(threads(&conn, &[thread_id.to_string()])?
        .remove(thread_id)
        .unwrap_or_default())
}

/// Open the account's state database (creating the account if needed).
pub fn open(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
) -> Result<crate::sqlite_pool::SqliteConnection> {
    imap_state::open_account(maildir_root, domain, localpart)
        .with_context(|| format!("opening the mail state of {localpart}@{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        imap_state::init_account(&root, "example.test", "user").unwrap();
        (dir, root)
    }

    fn all_emails(conn: &Connection, root: &Path) -> Result<Vec<EmailRow>> {
        let ids = conn
            .prepare("SELECT email_id FROM jmap_emails")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        emails(conn, root, "example.test", "user", &ids)
    }

    fn message(id: &str, refs: &str, subject: &str) -> Vec<u8> {
        format!(
            "From: A <a@x.test>\r\nTo: b@x.test\r\nSubject: {subject}\r\nMessage-ID: <{id}>\r\n{refs}\
             Date: Thu, 30 Oct 2014 14:12:00 +0000\r\n\r\nBody of {subject}\r\n"
        )
        .into_bytes()
    }

    /// A request that was given up does not go on reading the account.
    #[test]
    fn a_scan_stops_with_its_request() {
        let (_dir, root) = account();
        for id in ["1@x", "2@x", "3@x"] {
            let data = message(id, "", "hello");
            imap_state::append_message(&root, "example.test", "user", "INBOX", &data, vec![])
                .unwrap();
        }
        sync_account(&root, "example.test", "user").unwrap();
        let conn = open(&root, "example.test", "user").unwrap();
        let scan_all = Scan {
            mailbox: None,
            unseen: false,
            reads: &|_| true,
            order: ReceivedOrder::NewestFirst,
            fields: false,
            copies: false,
        };
        let (waiting, request) = cancel::request();
        let mut waiting = Some(waiting);
        let mut shown = 0;
        let result = request.run(|| {
            scan(&conn, &scan_all, |_| {
                shown += 1;
                waiting.take();
                Ok(true)
            })
        });
        assert!(result.is_err());
        assert_eq!(shown, 1);
        // The lock is gone, and the next request is answered.
        assert!(conn.is_autocommit());
        scan(&conn, &scan_all, |_| {
            shown += 1;
            Ok(true)
        })
        .unwrap();
        assert_eq!(shown, 4);
    }

    /// Given up at any moment, a request must not leave its snapshot open: the
    /// connection goes on to other requests, and nobody could write meanwhile.
    #[test]
    fn a_scan_that_was_given_up_leaves_no_snapshot() {
        let (_dir, root) = account();
        for id in ["1@x", "2@x", "3@x"] {
            let data = message(id, "", "hello");
            imap_state::append_message(&root, "example.test", "user", "INBOX", &data, vec![])
                .unwrap();
        }
        sync_account(&root, "example.test", "user").unwrap();
        let conn = open(&root, "example.test", "user").unwrap();
        let scan_all = Scan {
            mailbox: None,
            unseen: false,
            reads: &|_| true,
            order: ReceivedOrder::NewestFirst,
            fields: false,
            copies: false,
        };
        let began = std::time::Instant::now();
        scan(&conn, &scan_all, |_| Ok(true)).unwrap();
        let once = began.elapsed().max(std::time::Duration::from_micros(20));
        let (give_up, given) = std::sync::mpsc::channel::<(cancel::Waiting, _)>();
        let impatient = std::thread::spawn(move || {
            for (waiting, until) in given {
                while std::time::Instant::now() < until {
                    std::hint::spin_loop();
                }
                drop(waiting);
            }
        });
        for round in 0..5_000u32 {
            let (waiting, request) = cancel::request();
            let until = std::time::Instant::now() + once * (round % 500) / 400;
            give_up.send((waiting, until)).unwrap();
            let _ = request.run(|| scan(&conn, &scan_all, |_| Ok(true)));
            assert!(conn.is_autocommit(), "round {round}");
        }
        drop(give_up);
        impatient.join().unwrap();
    }

    #[test]
    fn changes_follow_every_write_path() {
        let (_dir, root) = account();
        let conn = open(&root, "example.test", "user").unwrap();
        sync_account(&root, "example.test", "user").unwrap();
        let start = state(&conn).unwrap();

        imap_state::append_message(
            &root,
            "example.test",
            "user",
            "INBOX",
            &message("1@x", "", "one"),
            vec![],
        )
        .unwrap();
        sync_account(&root, "example.test", "user").unwrap();
        let after_append = state(&conn).unwrap();
        let emails_changed = changes(&conn, "Email", start, None).unwrap().unwrap();
        assert_eq!(emails_changed.created.len(), 1);
        let email_id = emails_changed.created[0].clone();
        let mailboxes_changed = changes(&conn, "Mailbox", start, None).unwrap().unwrap();
        assert_eq!(mailboxes_changed.updated.len(), 1);
        assert!(mailboxes_changed.counts_only);
        let threads_changed = changes(&conn, "Thread", start, None).unwrap().unwrap();
        assert_eq!(threads_changed.created.len(), 1);

        // A flag change updates the email; a copy keeps it one email.
        imap_state::set_uid_flags(
            &root,
            "example.test",
            "user",
            "INBOX",
            1,
            vec!["\\Seen".into()],
        )
        .unwrap();
        imap_state::copy_message_by_uid(&root, "example.test", "user", "INBOX", 1, "Archive")
            .unwrap();
        let since_append = changes(&conn, "Email", after_append, None)
            .unwrap()
            .unwrap();
        assert_eq!(since_append.updated, vec![email_id.clone()]);
        assert!(since_append.created.is_empty());
        let rows = all_emails(&conn, &root).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].copies.len(), 2);
        assert!(rows[0].has_flag("\\seen"));

        // Moving keeps the email and its thread: an update, not a deletion
        // and a new email (both the single and the batch move).
        let before_move = state(&conn).unwrap();
        let thread_before = rows[0].thread_id.clone();
        for folder in ["Moved", "Later"] {
            imap_state::create_folder(&root, "example.test", "user", folder).unwrap();
        }
        let moved =
            imap_state::move_message_by_uid(&root, "example.test", "user", "Archive", 1, "Moved")
                .unwrap()
                .unwrap();
        let later = imap_state::transfer_messages_by_uid(
            &root,
            "example.test",
            "user",
            "INBOX",
            &[1],
            "Later",
            true,
        )
        .unwrap()[0]
            .1;
        sync_account(&root, "example.test", "user").unwrap();
        let after_move = changes(&conn, "Email", before_move, None).unwrap().unwrap();
        assert_eq!(after_move.updated, vec![email_id.clone()]);
        assert!(after_move.created.is_empty() && after_move.destroyed.is_empty());
        let threads_moved = changes(&conn, "Thread", before_move, None)
            .unwrap()
            .unwrap();
        assert!(threads_moved.created.is_empty() && threads_moved.destroyed.is_empty());
        assert_eq!(
            all_emails(&conn, &root).unwrap()[0].thread_id,
            thread_before
        );

        // Removing every copy destroys the email and its thread.
        let before_delete = state(&conn).unwrap();
        imap_state::delete_messages_by_uid(&root, "example.test", "user", "Moved", &[moved])
            .unwrap();
        imap_state::delete_messages_by_uid(&root, "example.test", "user", "Later", &[later])
            .unwrap();
        let deleted = changes(&conn, "Email", before_delete, None)
            .unwrap()
            .unwrap();
        assert_eq!(deleted.destroyed, vec![email_id]);
        let threads_deleted = changes(&conn, "Thread", before_delete, None)
            .unwrap()
            .unwrap();
        assert_eq!(threads_deleted.destroyed.len(), 1);
        // An email created and destroyed since the state is not reported.
        let whole = changes(&conn, "Email", start, None).unwrap().unwrap();
        assert!(whole.created.is_empty() && whole.destroyed.is_empty());

        // Mailbox create, rename and delete.
        let before_folders = state(&conn).unwrap();
        imap_state::create_folder(&root, "example.test", "user", "Projects").unwrap();
        let created = changes(&conn, "Mailbox", before_folders, None)
            .unwrap()
            .unwrap();
        assert_eq!(created.created.len(), 1);
        let after_create = state(&conn).unwrap();
        imap_state::rename_folder(&root, "example.test", "user", "Projects", "Plans").unwrap();
        let renamed = changes(&conn, "Mailbox", after_create, None)
            .unwrap()
            .unwrap();
        assert_eq!(renamed.updated, created.created);
        assert!(!renamed.counts_only);
        imap_state::delete_folder(&root, "example.test", "user", "Plans").unwrap();
        let destroyed = changes(&conn, "Mailbox", after_create, None)
            .unwrap()
            .unwrap();
        assert_eq!(destroyed.destroyed, created.created);

        assert_eq!(
            changes(&conn, "Email", state(&conn).unwrap() + 1, None).unwrap(),
            Err(ChangesError::CannotCalculate)
        );
    }

    #[test]
    fn replies_join_their_thread_and_counts_follow() {
        let (_dir, root) = account();
        for (id, refs) in [
            ("1@x", ""),
            ("2@x", "In-Reply-To: <1@x>\r\n"),
            ("3@x", "References: <1@x> <2@x>\r\n"),
            ("4@x", ""),
        ] {
            imap_state::append_message(
                &root,
                "example.test",
                "user",
                "INBOX",
                &message(id, refs, id),
                vec![],
            )
            .unwrap();
        }
        sync_account(&root, "example.test", "user").unwrap();
        let conn = open(&root, "example.test", "user").unwrap();
        let rows = all_emails(&conn, &root).unwrap();
        let thread_of = |subject: &str| {
            rows.iter()
                .find(|row| row.subject == subject)
                .unwrap()
                .thread_id
                .clone()
        };
        assert_eq!(thread_of("1@x"), thread_of("2@x"));
        assert_eq!(thread_of("1@x"), thread_of("3@x"));
        assert_ne!(thread_of("1@x"), thread_of("4@x"));
        let thread = threads(&conn, &[thread_of("1@x")]).unwrap();
        assert_eq!(thread[&thread_of("1@x")].len(), 3);
        let inbox = mailboxes(&conn)
            .unwrap()
            .into_iter()
            .find(|mailbox| mailbox.name == "INBOX")
            .unwrap();
        assert_eq!(inbox.total_emails, 4);
        assert_eq!(inbox.unread_emails, 4);
        assert_eq!(inbox.total_threads, 2);
        let row = rows.iter().find(|row| row.subject == "1@x").unwrap();
        assert_eq!(row.from, "A <a@x.test>");
        assert_eq!(row.preview, "Body of 1@x");
        assert_eq!(row.sent_at, Some(1_414_678_320));
    }

    /// Junk that names messages before they arrive does not make them one
    /// thread. Once it is taken out it counts like any other.
    #[test]
    fn junk_claims_no_references() {
        for taken_out in [false, true] {
            let (_dir, root) = account();
            let (domain, user) = ("example.test", "user");
            let put = |folder: &str, id: &str, refs: &str| {
                let data = message(id, refs, id);
                imap_state::append_message(&root, domain, user, folder, &data, vec![]).unwrap();
                sync_account(&root, domain, user).unwrap();
            };
            put("Junk", "junk@x", "References: <1@x> <2@x>\r\n");
            let conn = open(&root, domain, user).unwrap();
            let threads = || {
                let rows = all_emails(&conn, &root).unwrap();
                rows.into_iter()
                    .map(|row| (row.subject, row.thread_id))
                    .collect::<HashMap<_, _>>()
            };
            let before = threads();
            if taken_out {
                let (_, junk) = imap_state::load_folder(&root, domain, user, "Junk").unwrap();
                imap_state::transfer_messages_by_uid(
                    &root,
                    domain,
                    user,
                    "Junk",
                    &[junk[0].uid],
                    "INBOX",
                    true,
                )
                .unwrap();
                sync_account(&root, domain, user).unwrap();
            }
            put("INBOX", "1@x", "");
            put("INBOX", "2@x", "");
            let after = threads();
            assert_eq!(after["junk@x"], before["junk@x"]);
            assert_eq!(after["1@x"] == after["2@x"], taken_out);
            assert_eq!(after["1@x"] == after["junk@x"], taken_out);
        }
    }

    /// Push connections synchronize every few seconds: once everything is
    /// indexed, only emails that changed since are looked at.
    #[test]
    fn indexing_continues_from_the_last_state() {
        let (_dir, root) = account();
        let conn = open(&root, "example.test", "user").unwrap();
        let deliver = |id: &str| {
            imap_state::deliver_message(&root, "example.test", "user", &message(id, "", id))
                .unwrap()
                .1
        };
        let indexed = || -> Vec<String> {
            conn.prepare("SELECT subject FROM jmap_emails ORDER BY subject")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let sync = || sync_account(&root, "example.test", "user").unwrap();
        deliver("1");
        sync();
        assert_eq!(indexed(), ["1"]);
        // Indexing itself moves the state; after that it stands still, and
        // synchronizing writes nothing.
        sync();
        let settled = state(&conn).unwrap();
        let writes = conn
            .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .unwrap();
        sync();
        assert_eq!(state(&conn).unwrap(), settled);
        let after = conn
            .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .unwrap();
        assert_eq!(after, writes);

        let uid = deliver("2");
        imap_state::copy_message_by_uid(&root, "example.test", "user", "INBOX", uid, "Archive")
            .unwrap();
        imap_state::set_uid_flags(&root, "example.test", "user", "INBOX", uid, vec![]).unwrap();
        deliver("3");
        sync();
        assert_eq!(indexed(), ["1", "2", "3"]);
        // Gone before it was ever indexed.
        let gone = deliver("4");
        imap_state::delete_message_by_uid(&root, "example.test", "user", "INBOX", gone).unwrap();
        sync();
        assert_eq!(indexed(), ["1", "2", "3"]);
    }
}
