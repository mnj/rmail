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
use rmail_common::imap_state::Message;
use rmail_common::sqlite_pool::SqliteConnection;
use rmail_common::{folder_view, mime};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// The most drafts this is kept for; the oldest go first. Each still says it
/// itself.
const MAX_DRAFTS: i64 = 200;

/// How long after it was last known to be there a draft may turn up as another
/// one, in seconds.
const KEPT: i64 = 30 * 86_400;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS draft_choices (
        uidvalidity INTEGER NOT NULL,
        uid INTEGER NOT NULL,
        choice TEXT NOT NULL,
        message_id TEXT NOT NULL,
        in_reply_to TEXT NOT NULL,
        subject TEXT NOT NULL,
        recipients TEXT NOT NULL,
        kept_at INTEGER NOT NULL,
        asked INTEGER NOT NULL,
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
    /// Another program or window changed the draft since.
    changed_elsewhere: bool,
}

impl DraftProtection {
    /// The draft does not say it itself.
    pub(super) fn is_found_out(&self) -> bool {
        self.changed_elsewhere
    }

    pub(super) fn of(noted: Noted, changed_elsewhere: bool) -> Self {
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
    kept_at: i64,
    /// Its author was asked already whether another draft is this one, with
    /// nothing to connect them. That is not asked again.
    asked: bool,
}

impl Kept {
    fn is_recent(&self) -> bool {
        self.kept_at > now() - KEPT
    }

    fn id(&self) -> DraftId {
        (self.uidvalidity, self.uid)
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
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
        "SELECT uidvalidity, uid, choice, message_id, in_reply_to, subject, recipients,
                kept_at, asked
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
            kept_at: row.get(7)?,
            asked: row.get(8)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Those of the UIDs that are there, and the folder's UIDVALIDITY.
fn there(drafts: Drafts, uids: &[u64]) -> anyhow::Result<(u64, HashSet<u64>)> {
    let (folder, there) = folder_view::messages_by_uid(
        drafts.root,
        drafts.domain,
        drafts.local,
        drafts.folder,
        uids,
    )?;
    let there = there
        .into_iter()
        .filter(|message| !is_replaced(message))
        .map(|message| message.uid)
        .collect();
    Ok((folder.uidvalidity, there))
}

/// Some programs only mark the draft that they replaced.
pub(super) fn is_replaced(draft: &Message) -> bool {
    draft.flags.iter().any(|flag| flag == "\\Deleted")
}

/// What was chosen for all of `ones`.
fn together(ones: &[Kept]) -> Option<Noted> {
    let first = ones.first()?.choice;
    Some(if ones.iter().all(|one| one.choice == first) {
        first
    } else {
        Noted::Unclear
    })
}

/// What a draft that says nothing itself may be.
#[derive(Default)]
struct Origin {
    /// The drafts that are not there any more it may come from.
    from: Vec<Kept>,
    choice: Option<Noted>,
    /// Something connects it with them.
    known: bool,
}

/// Which of the drafts that are not there any more `message` may be, changed by
/// another program, and what was chosen for it.
fn origin(drafts: Drafts, uid: u64, message: &[u8]) -> anyhow::Result<Origin> {
    let mut all = kept(drafts)?;
    if all.is_empty() {
        return Ok(Origin::default());
    }
    let uids: Vec<u64> = all.iter().map(|one| one.uid).collect();
    let (uidvalidity, there) = there(drafts, &uids)?;
    // Found out before (`settle`).
    if let Some(at) = all.iter().position(|one| one.id() == (uidvalidity, uid)) {
        let itself = all.swap_remove(at);
        return Ok(Origin {
            choice: Some(itself.choice),
            from: vec![itself],
            known: true,
        });
    }
    let now = Traits::of(message);
    let same_id =
        |one: &Kept| !now.message_id.is_empty() && one.traits.message_id == now.message_id;
    // The new message comes after the one it replaces.
    all.retain(|one| {
        let current = one.uidvalidity == uidvalidity;
        one.is_recent()
            && (same_id(one) || !current || (one.uid < uid && !there.contains(&one.uid)))
    });
    let known = if all.iter().any(same_id) {
        all.retain(same_id);
        true
    } else if all.iter().any(|one| one.traits.seen_in(&now)) {
        all.retain(|one| one.traits.seen_in(&now));
        true
    } else {
        // One of them is gone, and this one says nothing: it may be another
        // message, or that one with everything changed.
        all.retain(|one| !one.asked);
        false
    };
    Ok(Origin {
        choice: together(&all).map(|choice| if known { choice } else { Noted::Unclear }),
        from: all,
        known,
    })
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
    Ok(chosen_for(drafts, uid, message)?.map(|noted| DraftProtection::of(noted, true)))
}

/// What was chosen for the draft `uid`, by itself or by what is kept.
pub(super) fn chosen_for(
    drafts: Drafts,
    uid: u64,
    message: &[u8],
) -> anyhow::Result<Option<Noted>> {
    if let Some(noted) = noted(message) {
        return Ok(Some(noted));
    }
    Ok(match crate::busy::optional(origin(drafts, uid, message))? {
        Some(origin) => origin.choice,
        None => Some(Noted::Unclear),
    })
}

/// The user is told what the draft `uid` was found to be, so that is kept for
/// this one. The ones it comes from are not looked for in others any more.
pub(super) fn settle(drafts: Drafts, uid: u64, message: &[u8]) -> anyhow::Result<()> {
    let Origin {
        from,
        choice: Some(choice),
        known,
    } = origin(drafts, uid, message)?
    else {
        return Ok(());
    };
    let (uidvalidity, there) = there(drafts, &[uid])?;
    if !there.contains(&uid) || from.iter().any(|one| one.id() == (uidvalidity, uid)) {
        return Ok(());
    }
    // It does not last longer for that.
    let kept_at = from.iter().map(|one| one.kept_at).min().unwrap_or_default();
    let mut conn = open(drafts)?;
    let tx = conn.transaction()?;
    for one in &from {
        let sql = if known {
            "DELETE FROM draft_choices WHERE uidvalidity = ?1 AND uid = ?2"
        } else {
            // The one that it really is may still come.
            "UPDATE draft_choices SET asked = 1 WHERE uidvalidity = ?1 AND uid = ?2"
        };
        tx.execute(sql, params![one.uidvalidity as i64, one.uid as i64])?;
    }
    insert(&tx, (uidvalidity, uid), choice, message, kept_at, true)?;
    tx.commit()?;
    Ok(())
}

/// A window has the draft `uid`, which is gone or was replaced. What was chosen
/// for the one that seems to come after it, by its likeness to `message`; with
/// `itself` also what was chosen for that one.
pub(super) fn since(
    drafts: Drafts,
    (uidvalidity, uid): (Option<u64>, u64),
    message: &[u8],
    itself: bool,
) -> anyhow::Result<Option<Noted>> {
    let mut all = kept(drafts)?;
    let same = |one: &Kept| uidvalidity.is_none_or(|seen| seen == one.uidvalidity);
    if itself && let Some(one) = all.iter().find(|one| one.uid == uid && same(one)) {
        return Ok(Some(one.choice));
    }
    let now = Traits::of(message);
    all.retain(|one| one.is_recent() && (!same(one) || one.uid > uid) && one.traits.seen_in(&now));
    Ok(together(&all))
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
        Some(noted) => noted,
    };
    let conn = open(drafts)?;
    conn.execute_batch(SCHEMA)?;
    insert(&conn, (uidvalidity, uid), choice, message, now(), false)?;
    conn.execute(
        "DELETE FROM draft_choices WHERE rowid <=
             (SELECT rowid FROM draft_choices ORDER BY rowid DESC LIMIT 1 OFFSET ?1)",
        [MAX_DRAFTS],
    )?;
    clear(drafts, &conn)
}

fn insert(
    conn: &Connection,
    (uidvalidity, uid): DraftId,
    choice: Noted,
    message: &[u8],
    kept_at: i64,
    asked: bool,
) -> rusqlite::Result<usize> {
    let traits = Traits::of(message);
    conn.execute(
        "INSERT OR REPLACE INTO draft_choices
             (uidvalidity, uid, choice, message_id, in_reply_to, subject, recipients, kept_at, asked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            uidvalidity as i64,
            uid as i64,
            choice.to_string(),
            traits.message_id,
            traits.in_reply_to,
            traits.subject,
            traits.recipients,
            kept_at,
            asked
        ],
    )
}

/// The time runs from when a draft was last known to be there, looked up once a
/// day. What was kept for one that has long been gone goes.
fn clear(drafts: Drafts, conn: &Connection) -> anyhow::Result<()> {
    let mut old = kept(drafts)?;
    old.retain(|one| one.kept_at < now() - 86_400);
    if old.is_empty() {
        return Ok(());
    }
    let uids: Vec<u64> = old.iter().map(|one| one.uid).collect();
    let (uidvalidity, there) = there(drafts, &uids)?;
    for one in old {
        let (validity, uid) = (one.uidvalidity as i64, one.uid as i64);
        if one.uidvalidity == uidvalidity && there.contains(&one.uid) {
            if !one.asked {
                conn.execute(
                    "UPDATE draft_choices SET kept_at = ?3 WHERE uidvalidity = ?1 AND uid = ?2",
                    params![validity, uid, now()],
                )?;
            }
        } else if !one.is_recent() {
            conn.execute(
                "DELETE FROM draft_choices WHERE uidvalidity = ?1 AND uid = ?2",
                params![validity, uid],
            )?;
        }
    }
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
        None => origin(drafts, uid, message)?
            .from
            .iter()
            .map(Kept::id)
            .collect(),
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
        .map(|one| one.id())
        .filter(|(_, uid)| uids.contains(uid))
        .collect();
    if ids.is_empty() {
        Ok(())
    } else {
        forget(drafts, &ids)
    }
}
