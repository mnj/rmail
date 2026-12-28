//! What a draft written in webmail was to be protected with, for when another
//! program changes it.
//!
//! The draft says it itself (`rmail_common::draft_protection`). But a program
//! that edits a draft stores a new message and deletes the old one, and does
//! not take over a header field it does not know. So for drafts that are to be
//! signed or encrypted the choice is also kept here, with what the new message
//! can be recognised by.
//!
//! When in doubt this asks once too often, never once too seldom: a wrong guess
//! only protects a draft that need not be, and the user sees that before
//! sending it. So what is kept goes only when its own draft is sent or deleted
//! here, or when the user has decided about the one it became. That a draft was
//! opened, or that time has passed, does not say that.

use std::collections::HashSet;
use std::path::Path;

use rmail_common::draft_protection::{self, Choice, Noted, Security, noted};
use rmail_common::imap_state::{Folder, Message};
use rmail_common::sqlite_pool::SqliteConnection;
use rmail_common::{folder_view, mime};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

/// The most drafts this is kept for that are long gone; the oldest go first.
const MAX_GONE: usize = 200;

/// For how long after a draft was first seen to be gone another one may be this
/// one with nothing left to know it by, in seconds.
const KEPT: i64 = draft_protection::GONE_SECONDS;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS draft_choices (
        uidvalidity INTEGER NOT NULL,
        uid INTEGER NOT NULL,
        choice TEXT NOT NULL,
        message_id TEXT NOT NULL,
        in_reply_to TEXT NOT NULL,
        subject TEXT NOT NULL,
        recipients TEXT NOT NULL,
        source INTEGER NOT NULL,
        asked INTEGER NOT NULL DEFAULT 0,
        gone_at INTEGER,
        closed_uidvalidity INTEGER,
        closed_uid INTEGER,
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

    /// In what `later` is like this one.
    fn likeness(&self, later: &Traits) -> u8 {
        let same = |a: &str, b: &str| !a.is_empty() && a == b;
        let one_of = |one: &str| later.recipients.lines().any(|other| one == other);
        [
            (MESSAGE_ID, same(&self.message_id, &later.message_id)),
            (IN_REPLY_TO, same(&self.in_reply_to, &later.in_reply_to)),
            (SUBJECT, same(&self.subject, &later.subject)),
            (RECIPIENTS, same(&self.recipients, &later.recipients)),
            (RECIPIENT, self.recipients.lines().any(one_of)),
        ]
        .into_iter()
        .filter_map(|(trait_, same)| same.then_some(trait_))
        .sum()
    }
}

const MESSAGE_ID: u8 = 16;
const IN_REPLY_TO: u8 = 8;
const SUBJECT: u8 = 4;
/// All of them, and at least one.
const RECIPIENTS: u8 = 2;
const RECIPIENT: u8 = 1;
/// Many drafts go to the same people.
const WEAK: u8 = RECIPIENTS | RECIPIENT;

/// Why a choice is kept for a draft.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The draft says it itself.
    Itself = 0,
    /// It is like one that is gone.
    Likeness = 1,
    /// One is gone, and nothing says which this one is.
    Guess = draft_protection::KEPT_AS_GUESS as isize,
    /// It was sent like that, and no other program changes it any more. But a
    /// window can still have it as it was before.
    Sent = draft_protection::KEPT_AS_SENT as isize,
}

struct Kept {
    uidvalidity: u64,
    uid: u64,
    choice: Noted,
    traits: Traits,
    source: Source,
    /// A draft that is like no other was taken for this one already, and its
    /// author asked. The next one is not.
    asked: bool,
    /// When that was first seen.
    gone_at: Option<i64>,
    /// UIDVALIDITY and the UID from which on drafts came too late to be this
    /// one, unless they are like it.
    closed: Option<DraftId>,
}

impl Kept {
    fn id(&self) -> DraftId {
        (self.uidvalidity, self.uid)
    }

    /// By when a draft was stored, not by when it is looked at: it may lie there
    /// for long.
    fn is_too_old_for(&self, (uidvalidity, uid): DraftId) -> bool {
        self.closed
            .is_some_and(|closed| closed.0 == uidvalidity && closed.1 <= uid)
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
    kept_in(&*open(drafts)?)
}

fn kept_in(conn: &Connection) -> anyhow::Result<Vec<Kept>> {
    let there = "SELECT EXISTS (SELECT 1 FROM sqlite_master
        WHERE type = 'table' AND name = 'draft_choices')";
    if !conn.query_row(there, [], |row| row.get::<_, bool>(0))? {
        return Ok(Vec::new());
    }
    let mut statement = conn.prepare(
        "SELECT uidvalidity, uid, choice, message_id, in_reply_to, subject, recipients,
                source, asked, gone_at, closed_uidvalidity, closed_uid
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
            source: match row.get(7)? {
                0 => Source::Itself,
                1 => Source::Likeness,
                draft_protection::KEPT_AS_SENT => Source::Sent,
                _ => Source::Guess,
            },
            asked: row.get(8)?,
            gone_at: row.get(9)?,
            closed: row
                .get::<_, Option<i64>>(10)?
                .zip(row.get::<_, Option<i64>>(11)?)
                .map(|(uidvalidity, uid)| (uidvalidity as u64, uid as u64)),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The folder, and which of `ones` are there.
fn there(drafts: Drafts, ones: &[Kept]) -> anyhow::Result<(Folder, HashSet<DraftId>)> {
    there_in(&*open(drafts)?, drafts, ones)
}

fn there_in(
    conn: &Connection,
    drafts: Drafts,
    ones: &[Kept],
) -> anyhow::Result<(Folder, HashSet<DraftId>)> {
    let uids: Vec<u64> = ones.iter().map(|one| one.uid).collect();
    let (folder, there) = folder_view::messages_by_uid_on(
        conn,
        drafts.root,
        drafts.domain,
        drafts.local,
        drafts.folder,
        &uids,
    )?;
    let there = there
        .into_iter()
        .filter(|message| !is_replaced(message))
        .map(|message| (folder.uidvalidity, message.uid))
        .collect();
    Ok((folder, there))
}

/// Some programs only mark the draft that they replaced.
pub(super) fn is_replaced(draft: &Message) -> bool {
    draft.flags.iter().any(|flag| flag == "\\Deleted")
}

/// What was chosen for all of `ones`.
fn together<'a>(ones: impl IntoIterator<Item = &'a Kept>) -> Option<Noted> {
    ones.into_iter()
        .map(|one| one.choice)
        .reduce(|one, other| if one == other { one } else { Noted::Unclear })
}

/// What a draft that says nothing itself may be.
#[derive(Default)]
struct Origin {
    /// What was chosen for the ones it may come from.
    choice: Option<Noted>,
    source: Option<Source>,
    /// The only one it is most like, in more than who it goes to.
    certain: Option<DraftId>,
    /// One that this explains. There may be more that became other drafts, so it
    /// explains no other.
    explained: Option<DraftId>,
    explained_gone_at: Option<i64>,
}

/// Which of those kept the draft `id` may be, changed by another program, and
/// what was chosen for it.
fn origin(all: &[Kept], there: &HashSet<DraftId>, id: DraftId, message: &[u8]) -> Origin {
    let now = Traits::of(message);
    // What a program stores in place of a draft comes after it. While that is
    // there this is another one, but for the few moments between the two.
    let may_be = |one: &Kept, likeness: u8| {
        one.id() != id
            && one.source != Source::Sent
            && (likeness & MESSAGE_ID != 0
                || one.uidvalidity != id.0
                || (one.uid < id.1 && !there.contains(&one.id())))
            && !(likeness & !WEAK == 0 && one.is_too_old_for(id))
    };
    let (mut like, unlike): (Vec<_>, Vec<_>) = all
        .iter()
        .map(|one| (one.traits.likeness(&now), one))
        .filter(|(likeness, one)| may_be(one, *likeness))
        .partition(|(likeness, _)| *likeness != 0);
    if like.iter().any(|(likeness, _)| likeness & MESSAGE_ID != 0) {
        like.retain(|(likeness, _)| likeness & MESSAGE_ID != 0);
    }
    // Those that nothing is known of yet. Two that are gone can have become two
    // others, so each is asked about once.
    let open: Vec<&Kept> = unlike
        .into_iter()
        .map(|(_, one)| one)
        .filter(|one| !one.asked)
        .collect();
    let explained = |ones: &[&Kept]| {
        ones.iter()
            .filter(|one| !one.asked)
            .max_by_key(|one| one.uid)
            .map(|one| (one.id(), one.gone_at))
            .unzip()
    };
    // Another one is like it in all that this one is, and in more.
    let is_less = |this: u8| {
        like.iter()
            .any(|(other, _)| other & this == this && *other != this)
    };
    let (best, less): (Vec<_>, Vec<_>) =
        like.iter().copied().partition(|(this, _)| !is_less(*this));
    if best.is_empty() {
        let (explained, gone_at) = explained(&open);
        return Origin {
            choice: explained.map(|_| Noted::Unclear),
            source: Some(Source::Guess),
            certain: None,
            explained,
            explained_gone_at: gone_at.flatten(),
        };
    }
    let is_weak = best.iter().all(|(likeness, _)| likeness & !WEAK == 0);
    let best: Vec<&Kept> = best.into_iter().map(|(_, one)| one).collect();
    let mut others: Vec<&Kept> = less.into_iter().map(|(_, one)| one).collect();
    if is_weak {
        others.extend(&open);
    }
    // It could be one of the others, which was to be protected more.
    let choice = together(best.iter().copied()).map(|choice| {
        if others.iter().all(|one| choice.covers(one.choice)) {
            choice
        } else {
            Noted::Unclear
        }
    });
    let certain = match best[..] {
        [one] if !is_weak && !there.contains(&one.id()) => Some(one.id()),
        _ => None,
    };
    let (explained, _) = explained(&best);
    Origin {
        choice,
        source: Some(Source::Likeness),
        certain,
        explained,
        explained_gone_at: None,
    }
}

/// The same, with what was found out before (`settle`).
fn look_up(drafts: Drafts, uid: u64, message: &[u8]) -> anyhow::Result<Option<Noted>> {
    let all = kept(drafts)?;
    if all.is_empty() {
        return Ok(None);
    }
    let (folder, there) = there(drafts, &all)?;
    let id = (folder.uidvalidity, uid);
    if let Some(itself) = all.iter().find(|one| one.id() == id) {
        return Ok(Some(itself.choice));
    }
    Ok(origin(&all, &there, id, message).choice)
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
    Ok(crate::busy::optional(look_up(drafts, uid, message))?.unwrap_or(Some(Noted::Unclear)))
}

/// The draft `uid` was opened, and what was chosen for it is kept with it from
/// now on: other programs do not take that over. The ones it may come from stay,
/// as its author has not decided anything yet.
pub(super) fn settle(drafts: Drafts, uid: u64, message: &[u8]) -> anyhow::Result<()> {
    let all = kept(drafts)?;
    let (folder, there) = there(drafts, &all)?;
    let id = (folder.uidvalidity, uid);
    if all.iter().any(|one| one.id() == id) {
        return Ok(());
    }
    let mut origin = origin(&all, &there, id, message);
    if let Some(said) = noted(message) {
        // One that was moved here, or kept by a program that knows no more.
        origin = Origin {
            choice: is_protected(said).then_some(said),
            source: Some(Source::Itself),
            ..Origin::default()
        };
    }
    let (Some(choice), Some(source)) = (origin.choice, origin.source) else {
        return Ok(());
    };
    let (_, still) =
        folder_view::message_by_uid(drafts.root, drafts.domain, drafts.local, drafts.folder, uid)?;
    if still.is_none_or(|draft| is_replaced(&draft)) {
        return Ok(());
    }
    let mut conn = open(drafts)?;
    conn.execute_batch(SCHEMA)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // It was opened twice, and explains only one.
    let known = "SELECT EXISTS (SELECT 1 FROM draft_choices WHERE uidvalidity = ?1 AND uid = ?2)";
    if tx.query_row(known, params![id.0 as i64, id.1 as i64], |row| row.get(0))? {
        return Ok(());
    }
    if let Some(explained) = origin.explained {
        mark_asked(&tx, explained)?;
    }
    insert(&tx, id, choice, message, source)?;
    if source == Source::Guess {
        // Else one that is gone would be guessed again and again, from one
        // draft to the next.
        set_gone_at(&tx, id, origin.explained_gone_at.unwrap_or_else(now))?;
    }
    tx.commit()?;
    note_gone(drafts, &conn)
}

fn set_gone_at(conn: &Connection, (uidvalidity, uid): DraftId, at: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE draft_choices SET gone_at = ?3 WHERE uidvalidity = ?1 AND uid = ?2",
        params![uidvalidity as i64, uid as i64, at],
    )
}

fn mark_asked(conn: &Connection, (uidvalidity, uid): DraftId) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE draft_choices SET asked = 1 WHERE uidvalidity = ?1 AND uid = ?2",
        params![uidvalidity as i64, uid as i64],
    )
}

/// A window has the draft `uid`, which is gone or was replaced. What was chosen
/// for the one that seems to come after it, by its likeness to `message`, or
/// found out for itself, or how it was sent; with `itself` also what it said.
pub(super) fn since(
    drafts: Drafts,
    (uidvalidity, uid): (Option<u64>, u64),
    message: &[u8],
    itself: bool,
) -> anyhow::Result<Option<Noted>> {
    let all = kept(drafts)?;
    let same = |one: &Kept| uidvalidity.is_none_or(|seen| seen == one.uidvalidity);
    if let Some(one) = all
        .iter()
        .find(|one| one.uid == uid && same(one) && (itself || one.source != Source::Itself))
    {
        return Ok(Some(one.choice));
    }
    let now = Traits::of(message);
    Ok(together(all.iter().filter(|one| {
        (!same(one) || one.uid > uid) && one.traits.likeness(&now) != 0
    })))
}

/// Whether nothing of `message` may go to an AI service: it is a draft that is,
/// or may be, to be encrypted, wherever its author has put it. `folder` is the
/// one it is in, one of the user's own.
pub(super) fn is_kept_from_ai(
    drafts: Drafts,
    folder: &Folder,
    message: &Message,
    bytes: &[u8],
) -> anyhow::Result<bool> {
    let is_drafts = match folder.special_use.as_deref() {
        Some(special) => special == "\\Drafts",
        None => folder.name.eq_ignore_ascii_case("Drafts"),
    };
    let chosen = if is_drafts {
        chosen_for(drafts, message.uid, bytes)?
    } else if rmail_common::trace_headers::has_header(bytes, "Received") {
        // Anybody can write the field into mail to somebody else.
        None
    } else if let Some(noted) = noted(bytes) {
        Some(noted)
    } else {
        let is_draft = |flag: &String| flag.eq_ignore_ascii_case("\\Draft");
        let may_be_lost =
            || draft_protection::may_be_lost(drafts.root, drafts.domain, drafts.local);
        (message.flags.iter().any(is_draft)
            && crate::busy::optional(may_be_lost())?.unwrap_or(true))
        .then_some(Noted::Unclear)
    };
    Ok(chosen.is_some_and(Noted::may_encrypt))
}

fn is_protected(noted: Noted) -> bool {
    !matches!(
        noted,
        Noted::Choice(Choice {
            security: Security::None,
            ..
        })
    )
}

/// `message` was saved as the draft `uid`.
pub(super) fn remember(drafts: Drafts, id: DraftId, message: &[u8]) -> anyhow::Result<()> {
    let Some(choice) = noted(message).filter(|noted| is_protected(*noted)) else {
        return Ok(());
    };
    let conn = open(drafts)?;
    conn.execute_batch(SCHEMA)?;
    insert(&conn, id, choice, message, Source::Itself)?;
    note_gone(drafts, &conn)
}

/// The user put these back among the drafts.
pub(super) fn remember_moved(drafts: Drafts, uids: &[u64]) -> anyhow::Result<()> {
    let (folder, messages) = folder_view::messages_by_uid(
        drafts.root,
        drafts.domain,
        drafts.local,
        drafts.folder,
        uids,
    )?;
    for message in messages {
        let bytes = rmail_common::maildir::read_message_file(&message.path)?;
        if noted(&bytes).is_some_and(is_protected) {
            remember(drafts, (folder.uidvalidity, message.uid), &bytes)?;
        }
    }
    Ok(())
}

fn insert(
    conn: &Connection,
    (uidvalidity, uid): DraftId,
    choice: Noted,
    message: &[u8],
    source: Source,
) -> rusqlite::Result<usize> {
    let traits = Traits::of(message);
    conn.execute(
        "INSERT OR REPLACE INTO draft_choices
             (uidvalidity, uid, choice, message_id, in_reply_to, subject, recipients, source)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            uidvalidity as i64,
            uid as i64,
            choice.to_string(),
            traits.message_id,
            traits.in_reply_to,
            traits.subject,
            traits.recipients,
            source as i64,
        ],
    )
}

/// The time runs from when a draft was first seen to be gone. What is kept for
/// one that is there, or not gone for long, always stays. With the connection
/// of the caller: it would wait for another one while it keeps that from others.
fn note_gone(drafts: Drafts, conn: &Connection) -> anyhow::Result<()> {
    let all = kept_in(conn)?;
    let (folder, there) = there_in(conn, drafts, &all)?;
    let mut long_gone = Vec::new();
    for one in &all {
        let is_there = there.contains(&one.id());
        if one.source == Source::Sent {
            if one.gone_at.is_none_or(|sent_at| sent_at <= now() - KEPT) {
                delete(conn, &[one.id()])?;
            }
            continue;
        }
        if is_there && one.source != Source::Guess {
            if one.gone_at.is_some() {
                draft_protection::not_gone(conn, one.id())?;
            }
            continue;
        }
        let Some(gone_at) = one.gone_at else {
            set_gone_at(conn, one.id(), now())?;
            continue;
        };
        if one.closed.is_none() && gone_at <= now() - KEPT {
            conn.execute(
                "UPDATE draft_choices SET closed_uidvalidity = ?3, closed_uid = ?4
                 WHERE uidvalidity = ?1 AND uid = ?2",
                params![
                    one.uidvalidity as i64,
                    one.uid as i64,
                    folder.uidvalidity as i64,
                    folder.uidnext as i64
                ],
            )?;
        }
        if one.closed.is_some() && !is_there {
            long_gone.push((gone_at, one.id()));
        }
    }
    long_gone.sort_unstable();
    long_gone.truncate(long_gone.len().saturating_sub(MAX_GONE));
    let ids: Vec<DraftId> = long_gone.into_iter().map(|(_, id)| id).collect();
    delete(conn, &ids)
}

fn delete(conn: &Connection, ids: &[DraftId]) -> anyhow::Result<()> {
    for (uidvalidity, uid) in ids {
        conn.execute(
            "DELETE FROM draft_choices WHERE uidvalidity = ?1 AND uid = ?2",
            params![*uidvalidity as i64, *uid as i64],
        )?;
    }
    Ok(())
}

/// What is kept for the draft `uid`, and the one it certainly comes from: its
/// author has decided now, and it is replaced or sent.
pub(super) fn kept_for(
    drafts: Drafts,
    id: DraftId,
    message: &[u8],
) -> anyhow::Result<Vec<DraftId>> {
    let mut ids = vec![id];
    if noted(message).is_none() {
        let all = kept(drafts)?;
        let (_, there) = there(drafts, &all)?;
        ids.extend(origin(&all, &there, id, message).certain);
    }
    Ok(ids)
}

pub(super) fn forget(drafts: Drafts, ids: &[DraftId]) -> anyhow::Result<()> {
    if ids.is_empty() || kept(drafts)?.is_empty() {
        return Ok(());
    }
    delete(&*open(drafts)?, ids)
}

/// The draft `id` with this content was sent, protected like that.
pub(super) fn sent(
    drafts: Drafts,
    id: DraftId,
    message: &[u8],
    choice: Noted,
) -> anyhow::Result<()> {
    if !is_protected(choice) {
        return Ok(());
    }
    let conn = open(drafts)?;
    conn.execute_batch(SCHEMA)?;
    insert(&conn, id, choice, message, Source::Sent)?;
    set_gone_at(&conn, id, now())?;
    note_gone(drafts, &conn)
}

/// The user put these drafts away, so no other can be one of them. One that does
/// not say itself what was chosen may be taken back.
pub(super) fn forget_deleted(
    drafts: Drafts,
    uidvalidity: Option<u64>,
    uids: &[u64],
) -> anyhow::Result<()> {
    let mut all = kept(drafts)?;
    if all.is_empty() {
        return Ok(());
    }
    let uidvalidity = match uidvalidity {
        Some(listed) => listed,
        None => there(drafts, &[])?.0.uidvalidity,
    };
    all.retain(|one| one.uidvalidity == uidvalidity && uids.contains(&one.uid));
    let conn = open(drafts)?;
    for one in &all {
        if one.source == Source::Itself {
            delete(&conn, &[one.id()])?;
        } else {
            mark_asked(&conn, one.id())?;
        }
    }
    Ok(())
}
