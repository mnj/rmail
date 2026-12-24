//! What a draft written in webmail was to be protected with, for when another
//! program changes it.
//!
//! The draft says it itself (`rmail_common::draft_protection`). But a program
//! that edits a draft stores a new message and deletes the old one, and does
//! not take over a header field it does not know. So for drafts that are to be
//! signed or encrypted the choice is also kept here, with what the new message
//! can be recognised by. A wrong guess only protects a draft that need not be,
//! and the user sees that before sending it.

use std::collections::HashSet;
use std::path::Path;

use rmail_common::draft_protection::{Choice, Noted, Security, noted};
use rmail_common::sqlite_pool::SqliteConnection;
use rmail_common::{folder_view, mime};
use rusqlite::params;
use serde::{Deserialize, Serialize};

/// The most drafts this is kept for; the oldest go first. Each still says it
/// itself.
const MAX_DRAFTS: i64 = 200;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS draft_choices (
        uidvalidity INTEGER NOT NULL,
        uid INTEGER NOT NULL,
        choice TEXT NOT NULL,
        message_id TEXT NOT NULL,
        in_reply_to TEXT NOT NULL,
        subject TEXT NOT NULL,
        recipients TEXT NOT NULL,
        PRIMARY KEY (uidvalidity, uid)
    );
";

/// The user's folder of drafts.
#[derive(Clone, Copy)]
pub(super) struct Drafts<'a> {
    pub root: &'a Path,
    pub domain: &'a str,
    pub local: &'a str,
    pub folder: &'a str,
}

/// UIDVALIDITY of Drafts, and the UID.
pub(super) type DraftId = (u64, u64);

/// How a draft is to be protected, for the browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct DraftProtection {
    /// `none`, `sign`, `encrypt`, `sign-encrypt`, or `ask` when something was
    /// chosen and nobody knows what.
    security: &'static str,
    /// `pgp` or `smime`.
    technology: Option<&'static str>,
    /// Another program changed the draft since.
    changed_elsewhere: bool,
}

impl DraftProtection {
    fn of(noted: Noted, changed_elsewhere: bool) -> Self {
        let (security, technology) = match noted {
            Noted::Choice(choice) => (
                choice.security.name(),
                choice.technology.map(|technology| technology.name()),
            ),
            Noted::Unclear => ("ask", None),
        };
        DraftProtection {
            security,
            technology,
            changed_elsewhere,
        }
    }
}

/// How the browser says it.
#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct Requested {
    #[serde(default)]
    security: String,
    #[serde(default)]
    technology: Option<String>,
}

impl Requested {
    /// The user has not decided yet: kept in the draft as what it is.
    pub(super) fn noted(&self) -> Noted {
        let choice = match &self.technology {
            Some(technology) => format!("{}; {technology}", self.security),
            None => self.security.clone(),
        };
        choice.parse().map_or(Noted::Unclear, Noted::Choice)
    }
}

/// What one draft can be recognised by in another.
struct Traits {
    message_id: String,
    in_reply_to: String,
    subject: String,
    /// One to a line, in lower case.
    recipients: String,
}

impl Traits {
    fn of(message: &[u8]) -> Self {
        let parsed = mime::parse_message(message);
        let recipients: Vec<String> = [&parsed.to, &parsed.cc, &parsed.bcc]
            .into_iter()
            .flat_map(|list| rmail_common::jmap::address::parse(list))
            .map(|address| address.email.trim().to_lowercase())
            .filter(|email| !email.is_empty())
            .collect();
        Traits {
            message_id: parsed.message_id.trim().to_string(),
            in_reply_to: parsed.in_reply_to.trim().to_string(),
            subject: parsed.subject.trim().to_lowercase(),
            recipients: recipients.join("\n"),
        }
    }

    /// Whether `later` looks like this one, changed.
    fn seen_in(&self, later: &Traits) -> bool {
        let same = |a: &str, b: &str| !a.is_empty() && a == b;
        same(&self.in_reply_to, &later.in_reply_to)
            || same(&self.subject, &later.subject)
            || self
                .recipients
                .lines()
                .any(|one| later.recipients.lines().any(|other| one == other))
    }
}

struct Kept {
    uidvalidity: u64,
    uid: u64,
    choice: Noted,
    traits: Traits,
}

fn open(drafts: Drafts) -> anyhow::Result<SqliteConnection> {
    rmail_common::jmap::store::open(drafts.root, drafts.domain, drafts.local)
}

/// Reading must not wait for somebody who writes, so it does not make the table.
fn kept(drafts: Drafts) -> anyhow::Result<Vec<Kept>> {
    let conn = open(drafts)?;
    let there = "SELECT EXISTS (SELECT 1 FROM sqlite_master
        WHERE type = 'table' AND name = 'draft_choices')";
    if !conn.query_row(there, [], |row| row.get::<_, bool>(0))? {
        return Ok(Vec::new());
    }
    let mut statement = conn.prepare(
        "SELECT uidvalidity, uid, choice, message_id, in_reply_to, subject, recipients
         FROM draft_choices ORDER BY rowid",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(Kept {
            uidvalidity: row.get::<_, i64>(0)? as u64,
            uid: row.get::<_, i64>(1)? as u64,
            choice: row
                .get::<_, String>(2)?
                .parse()
                .map_or(Noted::Unclear, Noted::Choice),
            traits: Traits {
                message_id: row.get(3)?,
                in_reply_to: row.get(4)?,
                subject: row.get(5)?,
                recipients: row.get(6)?,
            },
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Which of the drafts that are not there any more `message` may be, changed by
/// another program, and what was chosen for it.
fn origin(
    drafts: Drafts,
    uid: u64,
    message: &[u8],
) -> anyhow::Result<(Vec<DraftId>, Option<Noted>)> {
    let mut all = kept(drafts)?;
    if all.is_empty() {
        return Ok((Vec::new(), None));
    }
    let uids: Vec<u64> = all.iter().map(|one| one.uid).collect();
    let (folder, there) = folder_view::messages_by_uid(
        drafts.root,
        drafts.domain,
        drafts.local,
        drafts.folder,
        &uids,
    )?;
    // Some programs only mark the one they replaced.
    let there: HashSet<u64> = there
        .into_iter()
        .filter(|message| !message.flags.iter().any(|flag| flag == "\\Deleted"))
        .map(|message| message.uid)
        .collect();
    let now = Traits::of(message);
    let same_id =
        |one: &Kept| !now.message_id.is_empty() && one.traits.message_id == now.message_id;
    // The new message comes after the one it replaces.
    all.retain(|one| {
        let current = one.uidvalidity == folder.uidvalidity;
        !(current && one.uid == uid)
            && (same_id(one) || !current || (one.uid < uid && !there.contains(&one.uid)))
    });
    let mut choice = None;
    if all.iter().any(same_id) {
        all.retain(same_id);
    } else if all.iter().any(|one| one.traits.seen_in(&now)) {
        all.retain(|one| one.traits.seen_in(&now));
    } else if !all.is_empty() {
        // One of them is gone, and this one says nothing: it may be another
        // message, or that one with everything changed.
        choice = Some(Noted::Unclear);
    }
    for one in &all {
        choice = match choice {
            Some(before) if before != one.choice => Some(Noted::Unclear),
            _ => Some(one.choice),
        };
    }
    let ids = all.iter().map(|one| (one.uidvalidity, one.uid)).collect();
    Ok((ids, choice))
}

/// What a message says itself, wherever it is.
pub(super) fn said_in(message: &[u8]) -> Option<DraftProtection> {
    noted(message).map(|noted| DraftProtection::of(noted, false))
}

/// How the draft `uid` is to be protected, if that was ever said. When it
/// cannot be known the user is asked.
pub(super) fn of_draft(
    drafts: Drafts,
    uid: u64,
    message: &[u8],
) -> anyhow::Result<Option<DraftProtection>> {
    if let Some(said) = said_in(message) {
        return Ok(Some(said));
    }
    let choice = match crate::busy::optional(origin(drafts, uid, message))? {
        Some((_, choice)) => choice,
        None => Some(Noted::Unclear),
    };
    Ok(choice.map(|noted| DraftProtection::of(noted, true)))
}

/// `message` was saved as the draft `uid`.
pub(super) fn remember(
    drafts: Drafts,
    (uidvalidity, uid): DraftId,
    message: &[u8],
) -> anyhow::Result<()> {
    let choice = match noted(message) {
        None
        | Some(Noted::Choice(Choice {
            security: Security::None,
            ..
        })) => return Ok(()),
        Some(noted) => noted.to_string(),
    };
    let traits = Traits::of(message);
    let conn = open(drafts)?;
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT OR REPLACE INTO draft_choices
             (uidvalidity, uid, choice, message_id, in_reply_to, subject, recipients)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            uidvalidity as i64,
            uid as i64,
            choice,
            traits.message_id,
            traits.in_reply_to,
            traits.subject,
            traits.recipients
        ],
    )?;
    conn.execute(
        "DELETE FROM draft_choices WHERE rowid <=
             (SELECT rowid FROM draft_choices ORDER BY rowid DESC LIMIT 1 OFFSET ?1)",
        [MAX_DRAFTS],
    )?;
    Ok(())
}

/// What is kept for the draft `uid` and those it may come from: its author has
/// decided now, and it is replaced or sent.
pub(super) fn kept_for(
    drafts: Drafts,
    (uidvalidity, uid): DraftId,
    message: &[u8],
) -> anyhow::Result<Vec<DraftId>> {
    let mut ids = match noted(message) {
        Some(_) => Vec::new(),
        None => origin(drafts, uid, message)?.0,
    };
    ids.push((uidvalidity, uid));
    Ok(ids)
}

pub(super) fn forget(drafts: Drafts, ids: &[DraftId]) -> anyhow::Result<()> {
    if kept(drafts)?.is_empty() {
        return Ok(());
    }
    let conn = open(drafts)?;
    for (uidvalidity, uid) in ids {
        conn.execute(
            "DELETE FROM draft_choices WHERE uidvalidity = ?1 AND uid = ?2",
            params![*uidvalidity as i64, *uid as i64],
        )?;
    }
    Ok(())
}

/// The user put these drafts away, so no other can be one of them.
pub(super) fn forget_deleted(drafts: Drafts, uids: &[u64]) -> anyhow::Result<()> {
    let ids: Vec<_> = kept(drafts)?
        .into_iter()
        .map(|one| (one.uidvalidity, one.uid))
        .filter(|(_, uid)| uids.contains(uid))
        .collect();
    if ids.is_empty() {
        Ok(())
    } else {
        forget(drafts, &ids)
    }
}
