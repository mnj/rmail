//! Lists of conversations, and the messages of one (see
//! `rmail_common::conversations`).
//!
//! In a folder that somebody else shares, only its own messages count: what the
//! owner has elsewhere is not said, not even how much.

use std::collections::HashMap;

use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use rmail_common::conversations::{self, Conversation, Member};
use rmail_common::imap_state::{Folder, Message};
use rmail_common::{compose_store, hold, structured_log};
use serde::{Deserialize, Serialize};

use crate::outgoing::special_folder;

use super::{Location, Session, Shared, blocking, busy, internal_error, locate};

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/folders/{folder}/messages/{uid}/conversation",
            get(open),
        )
        .route("/api/conversations", put(choose))
}

/// Whether the user wants lists of conversations.
pub(crate) fn shown(mail_root: &std::path::Path, address: &str) -> Result<bool> {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Ok(false);
    };
    let shown = compose_store::conversations_shown(mail_root, domain, local);
    Ok(busy::optional(shown)?.unwrap_or(false))
}

#[derive(Deserialize)]
struct Choice {
    shown: bool,
}

async fn choose(State(state): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(choice) = serde_json::from_slice::<Choice>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match blocking(move || {
        let (domain, local) = (&session.domain, &session.localpart);
        compose_store::show_conversations(&state.mail_root, domain, local, choice.shown)
    })
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => internal_error(error),
    }
}

/// Drafts are opened one by one, to go on writing.
pub(super) fn possible(folder: &str) -> bool {
    folder != "Drafts"
}

/// What a row of a list says about its conversation.
#[derive(Serialize, Deserialize)]
pub(crate) struct Row {
    /// Stays the same while messages come and go, except when two
    /// conversations turn out to be one.
    pub id: String,
    pub count: usize,
    pub people: Vec<String>,
    pub senders: usize,
    pub uids: Vec<u64>,
    pub unseen: Vec<u64>,
    pub flagged: Vec<u64>,
}

impl From<Conversation> for Row {
    fn from(of: Conversation) -> Self {
        Self {
            id: of.id.to_string(),
            count: of.count,
            people: of.people,
            senders: of.senders,
            uids: of.uids,
            unseen: of.unseen,
            flagged: of.flagged,
        }
    }
}

/// The flags of a row: every one that a message has, but read only when all
/// are.
pub(super) fn flags(of: &Conversation) -> Vec<String> {
    let mut flags = of.flags.clone();
    if !of.unseen.is_empty() {
        flags.retain(|flag| !flag.eq_ignore_ascii_case("\\Seen"));
    }
    flags
}

/// The conversations of a page, by the UID of the message that stands for each.
#[derive(Default)]
pub(super) struct Groups {
    pub of: HashMap<u64, Conversation>,
    pub sorting: bool,
}

/// Put new messages into conversations. Returns whether older ones still wait.
/// When it fails, some messages stand for themselves until the next time.
fn sort(mail_root: &std::path::Path, at: &Location) -> bool {
    let (domain, local) = (&at.domain, &at.localpart);
    let sorted = conversations::sort_new(mail_root, domain, local, &at.folder);
    if let Err(error) = &sorted
        && !rmail_common::sqlite_pool::is_busy(error)
    {
        structured_log!(
            "warn", "webmail", "conversations_postponed",
            { "account": format!("{local}@{domain}"), "error": format!("{error:#}") }
        );
    }
    let wait = !sorted.unwrap_or(false);
    if wait {
        conversations::sort_later(mail_root, domain, local);
    }
    wait
}

pub(super) fn page(
    mail_root: &std::path::Path,
    at: &Location,
    offset: usize,
    limit: usize,
) -> Result<(Folder, usize, Vec<Message>, Groups)> {
    let sorting = sort(mail_root, at);
    let account = (mail_root, at.domain.as_str(), at.localpart.as_str());
    let (info, page) =
        conversations::newest_conversations(account, &at.folder, at.shared, offset, limit)?;
    let mut groups = Groups {
        sorting,
        ..Groups::default()
    };
    let messages = page.rows.into_iter().map(|(message, group)| {
        groups.of.extend(group.map(|group| (message.uid, group)));
        message
    });
    let messages = messages.collect();
    Ok((info, page.total, messages, groups))
}

/// One message of an open conversation, as its line shows it.
#[derive(Serialize)]
struct Line {
    folder: String,
    uidvalidity: u64,
    uid: u64,
    flags: Vec<String>,
    internal_date: i64,
    size: u64,
    from: String,
    to: String,
    cc: String,
    bcc: String,
    subject: String,
    snippet: String,
    has_attachments: bool,
    /// It waits to be sent, until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    send_at: Option<i64>,
}

/// Messages can be scheduled so long ahead, and a day more.
const PLANNED_SECONDS: i64 = 31 * 86_400;

/// When those in Sent that are not sent yet will be, by folder and UID.
fn planned(
    mail_root: &std::path::Path,
    session: &Session,
    members: &[Member],
) -> Result<HashMap<(String, u64), i64>> {
    let since = chrono::Utc::now().timestamp() - PLANNED_SECONDS;
    if members.iter().all(|one| one.internaldate < since) {
        return Ok(HashMap::new());
    }
    let (domain, local) = (&session.domain, &session.localpart);
    let sent = special_folder(mail_root, domain, local, "\\Sent", "Sent")?;
    if !members.iter().any(|one| one.folder == sent) {
        return Ok(HashMap::new());
    }
    let planned = hold::planned(mail_root, &session.address)?;
    let copies = members.iter().filter(|one| one.folder == sent);
    Ok(copies
        .filter_map(|one| {
            let at = *planned.get(&one.message_id)?;
            Some(((one.folder.clone(), one.uid), at))
        })
        .collect())
}

/// The messages of the conversation that a message belongs to, oldest first.
async fn open(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, u64)>,
) -> Response {
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let found = blocking(move || {
        let at = locate(&state, &session, &folder)?;
        sort(&state.mail_root, &at);
        let account = (
            state.mail_root.as_path(),
            at.domain.as_str(),
            at.localpart.as_str(),
        );
        let (_, members) = conversations::conversation(account, &at.folder, at.shared, uid)?;
        let planned = match &members {
            Some(members) if !at.shared => planned(&state.mail_root, &session, members)
                .unwrap_or_else(|error| {
                    // The conversation is shown without that, too.
                    structured_log!(
                        "warn", "webmail", "scheduled_not_read",
                        { "error": format!("{error:#}") }
                    );
                    HashMap::new()
                }),
            _ => HashMap::new(),
        };
        let line = |member: Member| Line {
            send_at: planned.get(&(member.folder.clone(), member.uid)).copied(),
            // The name the request used: a shared folder has another here.
            folder: match at.shared {
                true => folder.clone(),
                false => member.folder,
            },
            uidvalidity: member.uidvalidity,
            uid: member.uid,
            flags: member.flags,
            internal_date: member.internaldate,
            size: member.size,
            from: member.from,
            to: member.to,
            cc: member.cc,
            bcc: member.bcc,
            subject: member.subject,
            snippet: member.preview,
            has_attachments: member.has_attachment,
        };
        Ok(members.map(|members| members.into_iter().map(line).collect::<Vec<_>>()))
    })
    .await;
    match found {
        Ok(Some(messages)) => Json(serde_json::json!({ "messages": messages })).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => busy::or(error, |_| StatusCode::NOT_FOUND),
    }
}

#[cfg(test)]
#[path = "../conversations_tests.rs"]
mod tests;
