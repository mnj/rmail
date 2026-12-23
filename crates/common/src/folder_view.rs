//! Answers about a folder that do not read all of it.
//!
//! [`crate::imap_state::load_folder`] is right for an IMAP session, which
//! numbers every message. A mail app asks for less: how many messages wait in
//! each folder, one page of the newest ones, one message. With 100,000
//! messages in a folder that is the difference between a tenth of a second and
//! nothing, so those questions are answered here from indexes and totals.
//!
//! Each folder row holds totals of its messages. Triggers maintain them, so
//! they change in the same transaction as the rows they count, whichever code
//! (or older rMail version) changes those, exactly like the account's storage
//! use (see `imap_state::ensure_usage_total`).
//!
//! Nothing here makes a folder. One that does not exist, perhaps because it was
//! deleted or renamed a moment ago, is the error [`imap_state::FolderMissing`].

use crate::imap_state::{
    FOLDER_COLUMNS, FOLDER_ORDER, Folder, FolderSummary, Message, add_column_if_missing,
    folder_from_row, folder_id, read_messages, with_folder,
};
use crate::maildir::mailbox_dir;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// SQL that is true for a row of `messages` with the flag, which is given in
/// lower case. Flags are stored as a JSON list, where a backslash is doubled
/// and a quote inside a flag escaped, so nothing else looks like `"\\seen"`.
/// `lower` folds ASCII only, as flags are compared everywhere else.
fn flagged(row: &str, flag: &str) -> String {
    format!(r#"(instr(lower({row}flags), '"\\{flag}"') > 0)"#)
}

/// SQL that is true for an unseen row of `messages`. The partial index
/// `idx_messages_unseen` is only used for a condition written the same way.
pub(crate) fn unseen(row: &str) -> String {
    format!("NOT {}", flagged(row, "seen"))
}

/// The totals a folder row holds, and how to add them up from its messages.
fn totals() -> [(&'static str, String); 5] {
    let deleted = flagged("", "deleted");
    [
        ("message_count", "COUNT(*)".to_string()),
        ("unseen_count", format!("COALESCE(SUM({}), 0)", unseen(""))),
        ("deleted_count", format!("COALESCE(SUM({deleted}), 0)")),
        (
            "deleted_size",
            format!("COALESCE(SUM({deleted} * size), 0)"),
        ),
        ("total_size", "COALESCE(SUM(size), 0)".to_string()),
    ]
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<()> {
    for (column, _) in totals() {
        add_column_if_missing(conn, "folders", column, "INTEGER NOT NULL DEFAULT 0")?;
    }
    let count = |sign: char, row: &str| {
        let deleted = flagged(row, "deleted");
        format!(
            "UPDATE folders SET message_count = message_count {sign} 1,
                 unseen_count = unseen_count {sign} ({unseen}),
                 deleted_count = deleted_count {sign} {deleted},
                 deleted_size = deleted_size {sign} {deleted} * {row}size,
                 total_size = total_size {sign} {row}size
             WHERE id = {row}folder_id;",
            unseen = unseen(row),
        )
    };
    conn.execute_batch(&format!(
        "
        CREATE TRIGGER IF NOT EXISTS totals_message_inserted AFTER INSERT ON messages
        BEGIN {plus} END;
        CREATE TRIGGER IF NOT EXISTS totals_message_deleted AFTER DELETE ON messages
        BEGIN {minus} END;
        CREATE TRIGGER IF NOT EXISTS totals_message_changed
            AFTER UPDATE OF flags, size, folder_id ON messages
            WHEN OLD.flags IS NOT NEW.flags OR OLD.size != NEW.size
              OR OLD.folder_id != NEW.folder_id
        BEGIN {minus} {plus} END;
        ",
        plus = count('+', "NEW."),
        minus = count('-', "OLD."),
    ))?;
    repair_totals(conn, None)
}

/// The indexes lists are read from. They hold every column that decides about
/// an order or a count, so that only the rows of the answer are looked up.
pub(crate) fn indexes() -> [String; 5] {
    [
        // The pages of a folder.
        "idx_messages_folder_date ON messages(folder_id, internaldate, uid)".to_string(),
        // The mailboxes of an email.
        "idx_messages_email ON messages(email_id, folder_id)".to_string(),
        // The unread emails of a mailbox.
        format!(
            "idx_messages_unseen ON messages(folder_id, email_id) WHERE {}",
            unseen("")
        ),
        // The emails of the account, and their threads, in JMAP's order.
        "idx_jmap_emails_received ON jmap_emails(received_at DESC, email_id, thread_id)"
            .to_string(),
        // What JMAP may forget, which is looked for after every change.
        "idx_jmap_changes_destroyed ON jmap_changes(changed_at, seq) WHERE destroyed = 1"
            .to_string(),
    ]
    .map(|index| format!("CREATE INDEX IF NOT EXISTS {index}"))
}

/// Add up the totals of one folder, or of all, and correct those that differ.
/// The caller holds a transaction, as for `imap_state::repair_usage`.
pub(crate) fn repair_totals(conn: &Connection, folder: Option<i64>) -> Result<()> {
    let columns = totals().map(|(column, _)| column).join(", ");
    let sums = totals().map(|(_, sum)| sum).join(", ");
    conn.prepare_cached(&format!(
        "UPDATE folders SET ({columns}) = (SELECT {sums} FROM messages WHERE folder_id = folders.id)
         WHERE (?1 IS NULL OR id = ?1)
           AND ({columns}) IS NOT (SELECT {sums} FROM messages WHERE folder_id = folders.id)"
    ))?
    .execute(params![folder])?;
    Ok(())
}

fn summary_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FolderSummary> {
    let total = |name| row.get::<_, i64>(name);
    Ok(FolderSummary {
        folder: folder_from_row(row)?,
        messages: total("message_count")? as usize,
        unseen: total("unseen_count")? as usize,
        deleted: total("deleted_count")? as usize,
        deleted_size: total("deleted_size")? as u64,
        size: total("total_size")? as u64,
    })
}

fn summary_columns() -> String {
    format!(
        "{FOLDER_COLUMNS}, {}",
        totals().map(|(column, _)| column).join(", ")
    )
}

/// Every folder with its totals, as of the last time it was reconciled.
pub(crate) fn summaries(conn: &Connection) -> Result<Vec<FolderSummary>> {
    conn.prepare_cached(&format!(
        "SELECT {} FROM folders ORDER BY {FOLDER_ORDER}",
        summary_columns()
    ))?
    .query_map([], summary_from_row)?
    .collect::<rusqlite::Result<_>>()
    .map_err(Into::into)
}

pub(crate) fn summary(conn: &Connection, name: &str) -> Result<Option<FolderSummary>> {
    conn.prepare_cached(&format!(
        "SELECT {} FROM folders WHERE name = ?1",
        summary_columns()
    ))?
    .query_row(params![name], summary_from_row)
    .optional()
    .map_err(Into::into)
}

/// The columns [`read_messages`] takes.
const MESSAGE_COLUMNS: &str = "uid, filename, subdir, flags, size, internaldate, internaldate_tz, save_date, modseq, email_id";

/// Part of a folder, newest message first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePage {
    /// Messages in the whole folder.
    pub total: usize,
    pub messages: Vec<Message>,
}

/// `limit` messages from `offset`, the newest first and those of the same
/// second by descending UID, with the size of the folder in the same snapshot.
pub fn newest_messages(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    mailbox: &str,
    offset: usize,
    limit: usize,
) -> Result<(Folder, MessagePage)> {
    let bound = |value: usize| i64::try_from(value).unwrap_or(i64::MAX);
    with_folder(maildir_root, domain, localpart, mailbox, |tx, folder| {
        let id = folder_id(tx, &folder.name)?.context("missing folder")?;
        let messages = read_messages(
            tx,
            &format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages WHERE folder_id = ?1
                 ORDER BY internaldate DESC, uid DESC LIMIT ?2 OFFSET ?3"
            ),
            params![id, bound(limit), bound(offset)],
            &mailbox_dir(maildir_root, domain, localpart, &folder.name)?,
        )?;
        let total = summary(tx, &folder.name)?.map_or(0, |summary| summary.messages);
        Ok(MessagePage { total, messages })
    })
}

/// The UIDs of the whole folder in the order of [`newest_messages`].
pub fn newest_uids(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    mailbox: &str,
) -> Result<(Folder, Vec<u64>)> {
    with_folder(maildir_root, domain, localpart, mailbox, |tx, folder| {
        let id = folder_id(tx, &folder.name)?.context("missing folder")?;
        tx.prepare_cached(
            "SELECT uid FROM messages WHERE folder_id = ?1 ORDER BY internaldate DESC, uid DESC",
        )?
        .query_map([id], |row| Ok(row.get::<_, i64>(0)? as u64))?
        .collect::<rusqlite::Result<_>>()
        .map_err(Into::into)
    })
}

/// The messages with these UIDs that are in the folder, in the order asked for.
pub fn messages_by_uid(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    mailbox: &str,
    uids: &[u64],
) -> Result<(Folder, Vec<Message>)> {
    with_folder(maildir_root, domain, localpart, mailbox, |tx, folder| {
        let id = folder_id(tx, &folder.name)?.context("missing folder")?;
        let dir = mailbox_dir(maildir_root, domain, localpart, &folder.name)?;
        let sql =
            format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE folder_id = ?1 AND uid = ?2");
        let mut found = Vec::new();
        // UIDs have 32 bits; a larger one names no message.
        for uid in uids.iter().filter_map(|uid| i64::try_from(*uid).ok()) {
            found.extend(read_messages(tx, &sql, params![id, uid], &dir)?);
        }
        Ok(found)
    })
}

/// The message with this UID, if it is in the folder.
pub fn message_by_uid(
    maildir_root: &Path,
    domain: &str,
    localpart: &str,
    mailbox: &str,
    uid: u64,
) -> Result<(Folder, Option<Message>)> {
    let (folder, mut found) = messages_by_uid(maildir_root, domain, localpart, mailbox, &[uid])?;
    Ok((folder, found.pop()))
}

/// The folder alone, brought up to date.
pub fn folder(maildir_root: &Path, domain: &str, localpart: &str, mailbox: &str) -> Result<Folder> {
    Ok(with_folder(maildir_root, domain, localpart, mailbox, |_, _| Ok(()))?.0)
}

#[cfg(test)]
#[path = "folder_view_tests.rs"]
pub(crate) mod tests;
