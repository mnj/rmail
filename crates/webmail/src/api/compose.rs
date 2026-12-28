//! Composing: sending, drafts, scheduled sending (undo send and send
//! later), identities and signatures, compose preferences, address
//! suggestions and quoting. Messages go out through this server's
//! submission service as the signed-in user (see `crate::submit`); a copy
//! goes to Sent. Scheduled messages wait in `rmail_common::hold` until the
//! outbound worker releases them.

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine;
use rmail_common::compose::{self, Outgoing, OutgoingAttachment};
use rmail_common::compose_html::{self, DataImages};
use rmail_common::draft_protection::{self, Noted};
use rmail_common::message_size::{max_attachment_bytes, max_message_bytes, megabytes};
use rmail_common::{compose_store, folder_view, hold, imap_state};
use serde::{Deserialize, Serialize};

use super::after_sending::{self, Answered, Chosen, OldDraft, Rest};
use super::draft_choices::{self, DraftProtection, Drafts, Requested};
use super::{Session, Shared, blocking, internal_error};
use crate::jmap::identity;
use crate::outgoing::special_folder;
use crate::{busy, message_body};

const MAX_RECIPIENTS: usize = 100;
/// Largest signature kept (it may hold a small inline logo).
const MAX_SIGNATURE_BYTES: usize = 256 * 1024;
/// Longest From header taken over from a draft that is not the user's own.
const MAX_FROM_BYTES: usize = 1000;
/// Longest one that is looked at, and how much of a name, or of a header that
/// cannot be read, is left of one that does not fit.
const MAX_FROM_READ: usize = 64 * 1024;
const MAX_LEFT_CHARS: usize = 60;
/// Address suggestions returned for one query.
const MAX_SUGGESTIONS: usize = 8;
/// Sent messages searched for the copy of a scheduled message on cancel.
const SENT_SEARCH: usize = 500;

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/scheduled", get(scheduled))
        .route("/api/scheduled/{id}/cancel", post(cancel_scheduled))
        .route("/api/scheduled/{id}/stop", post(stop_scheduled))
        .route("/api/identities", get(identities))
        .route("/api/identities/{id}", put(update_identity))
        .route(
            "/api/compose/settings",
            get(compose_settings).put(save_compose_settings),
        )
        .route("/api/contacts", get(contacts))
        .route(
            "/api/folders/{folder}/messages/{uid}/compose",
            get(compose_source),
        )
}

/// The routes whose requests carry a whole message (`crate::message_body`).
pub(crate) fn message_routes() -> Router<Shared> {
    Router::new()
        .route("/api/send", post(send))
        .route("/api/compose/entity", post(entity))
        .route("/api/drafts", post(save_draft))
}

/// Why a message that does not fit is refused. The submission service would
/// refuse it as well.
fn too_large(what: &str) -> String {
    format!(
        "the {what} is larger than {}",
        megabytes(max_message_bytes())
    )
}

#[derive(Deserialize)]
struct UploadedAttachment {
    filename: String,
    #[serde(default)]
    content_type: String,
    /// Base64.
    data: String,
}

/// An attachment of a stored message, included without uploading it again
/// (forwarding, or a draft's attachments).
#[derive(Deserialize)]
struct StoredAttachment {
    folder: String,
    uid: u64,
    /// Under which the window has seen it. A window can be open for days, and
    /// must not send a file of another message.
    #[serde(default)]
    uidvalidity: Option<u64>,
    index: usize,
}

/// The message being replied to or forwarded; marked after sending.
#[derive(Deserialize)]
struct Source {
    folder: String,
    uid: u64,
    /// `reply` or `forward`.
    kind: String,
}

#[derive(Deserialize)]
struct ComposeRequest {
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text: String,
    /// The body as HTML (from the editor); when present it replaces `text`,
    /// which is then generated from it.
    #[serde(default)]
    html: Option<String>,
    /// The identity to send as; the account's own address by default.
    #[serde(default)]
    identity_id: Option<String>,
    /// Who a draft is from as long as that is none of the user's addresses (any
    /// more): it stays so until they choose. Nothing is sent from it.
    #[serde(default)]
    draft_from: Option<String>,
    #[serde(default)]
    in_reply_to: Option<String>,
    #[serde(default)]
    references: Option<String>,
    #[serde(default)]
    attachments: Vec<UploadedAttachment>,
    #[serde(default)]
    stored_attachments: Vec<StoredAttachment>,
    #[serde(default)]
    source: Option<Source>,
    /// The draft this message replaces (removed once sent or re-saved).
    #[serde(default)]
    draft_uid: Option<u64>,
    /// The UIDVALIDITY of Drafts that `draft_uid` is from.
    #[serde(default)]
    draft_uidvalidity: Option<u64>,
    /// Hold the message this many seconds so it can be undone.
    #[serde(default)]
    delay: Option<u32>,
    /// Send at this time (Unix seconds) instead of now.
    #[serde(default)]
    send_at: Option<i64>,
    /// The body, signed or encrypted in the browser from what
    /// `/api/compose/entity` made of this request; sent as it is.
    #[serde(default)]
    entity: Option<String>,
    /// How the message is to be protected. The browser does it: here this is
    /// kept with a draft, and nothing is sent that is not protected like that.
    #[serde(default)]
    protection: Option<Requested>,
    /// What was chosen in another window, if the user was told: `protection`
    /// is what they decided after that.
    #[serde(default)]
    seen_protection: Option<Requested>,
}

/// How a message is to be protected, as the window has it that it comes from.
struct Wanted {
    /// `None` from a page that was loaded before the server knew of this.
    chosen: Option<Noted>,
    seen: Option<Noted>,
}

impl Wanted {
    fn of(input: &ComposeRequest) -> Self {
        Wanted {
            chosen: input.protection.as_ref().map(Requested::noted),
            seen: input.seen_protection.as_ref().map(Requested::noted),
        }
    }

    /// What another window chose for the draft since, when this one has less
    /// and its user does not know.
    fn missed(&self, draft: Chosen) -> Option<Noted> {
        let Chosen::Since(Some(theirs)) = draft else {
            return None;
        };
        (self.seen != Some(theirs) && !self.chosen?.covers(theirs)).then_some(theirs)
    }
}

/// Why a message is not sent that is not protected as was chosen.
#[derive(Debug)]
enum NotSent {
    /// The page cannot say how it is to be protected.
    OldPage,
    ChangedElsewhere(Noted),
}

impl std::fmt::Display for NotSent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NotSent::OldPage => {
                "Nothing was sent: this message may have to be signed or encrypted, and this page \
                 is from before the server was updated. Save the draft, load the page again and \
                 send it from Drafts"
            }
            NotSent::ChangedElsewhere(_) => {
                "Nothing was sent: this draft was changed, sent or deleted elsewhere. Check how it is to \
                 be protected"
            }
        })
    }
}

impl std::error::Error for NotSent {}

/// What was chosen for the draft that `message` replaces.
fn chosen_before(
    state: &Shared,
    session: &Session,
    draft: &OldDraft,
    message: &[u8],
    wanted: &Wanted,
) -> anyhow::Result<Chosen> {
    let (root, domain, local) = (&state.mail_root, &session.domain, &session.localpart);
    let folder = special_folder(root, domain, local, "\\Drafts", "Drafts")?;
    let drafts = Drafts {
        root,
        domain,
        local,
        folder: &folder,
    };
    draft.chosen(drafts, message, wanted.chosen.is_none())
}

/// The user's identities (creating the default one the first time), without
/// those whose address is not theirs any more: nothing can be sent from there.
fn load_identities(state: &Shared, session: &Session) -> anyhow::Result<Vec<identity::Identity>> {
    let conn =
        rmail_common::jmap::store::open(&state.mail_root, &session.domain, &session.localpart)?;
    let all = identity::list(&conn, &session.address)?;
    identity::still_theirs(&state.db_path, &session.address, all)
}

/// `Name <address>`, or the bare address without a name.
fn mailbox(name: &str, email: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && !"<>\"".contains(*c))
        .collect();
    if name.trim().is_empty() {
        email.to_string()
    } else {
        format!("{} <{email}>", name.trim())
    }
}

/// The From header and envelope sender: the chosen identity (identities
/// only ever hold the user's own address or aliases that deliver to them),
/// else the account's own address with its identity's name.
fn sender(
    state: &Shared,
    session: &Session,
    identity_id: Option<&str>,
) -> anyhow::Result<(String, String)> {
    let identities = load_identities(state, session)?;
    let chosen = match identity_id {
        Some(id) => Some(
            identities
                .iter()
                .find(|identity| identity.id == id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "The address this message is from is not yours any more: choose another one"
                    )
                })?,
        ),
        None => identities
            .iter()
            .find(|identity| identity.email.eq_ignore_ascii_case(&session.address)),
    };
    Ok(match chosen {
        Some(identity) => (
            mailbox(&identity.name, &identity.email),
            identity.email.clone(),
        ),
        None => (session.address.clone(), session.address.clone()),
    })
}

/// The From field of a draft that is from none of the user's addresses, or not
/// from one alone, as it was before. `None` when it is from one, or from nobody.
fn foreign_sender(
    state: &Shared,
    session: &Session,
    input: &ComposeRequest,
) -> anyhow::Result<Option<String>> {
    let Some(from) = input
        .draft_from
        .as_deref()
        .filter(|from| from.contains('@'))
    else {
        return Ok(None);
    };
    if let Some(id) = &input.identity_id
        && load_identities(state, session)?
            .iter()
            .any(|identity| identity.id == *id)
    {
        return Ok(None);
    }
    Ok(Some(whole_from(from).unwrap_or_else(|| lost_from(from))))
}

/// All of the From field `from`, if it reads the same once it is written. Of a
/// single address that has a long name the name is shortened.
fn whole_from(from: &str) -> Option<String> {
    use rmail_common::jmap::address;
    if from.len() > MAX_FROM_READ {
        return None;
    }
    let from: String = from.chars().filter(|c| !c.is_control()).collect();
    let mut all = address::parse(&from);
    let write = |all: &[address::EmailAddress]| {
        let written = all.iter().map(address::format).collect::<Vec<_>>();
        written.join(", ")
    };
    let mut written = write(&all);
    if written.len() > MAX_FROM_BYTES
        && let [
            address::EmailAddress {
                name: Some(name), ..
            },
        ] = all.as_mut_slice()
    {
        let start: String = name.chars().take(MAX_LEFT_CHARS).collect();
        *name = format!("{}\u{2026}", start.trim_end());
        written = write(&all);
    }
    let whole = !all.is_empty()
        && all.iter().all(|one| {
            let parts = one.email.rsplit_once('@');
            parts.is_some_and(|(local, domain)| {
                !local.is_empty() && !domain.is_empty() && !domain.contains(['"', '<', '>'])
            })
        })
        && written.len() <= MAX_FROM_BYTES
        && address::parse(&written) == all;
    whole.then_some(written)
}

/// What stands for a From field that cannot be kept: an address that is
/// nobody's, so that the window asks again, with the beginning of the old one.
fn lost_from(from: &str) -> String {
    let start: String = from
        .chars()
        .filter(|c| !c.is_control() && !"<>\"\\".contains(*c))
        .take(MAX_LEFT_CHARS)
        .collect();
    rmail_common::jmap::address::format(&rmail_common::jmap::address::EmailAddress {
        name: Some(start.trim().to_string()),
        email: compose::UNKNOWN_SENDER.to_string(),
    })
}

/// Turn the request into a message from the signed-in user; also returns
/// the envelope sender.
fn outgoing(
    state: &Shared,
    session: &Session,
    input: ComposeRequest,
) -> anyhow::Result<(Outgoing, String, Option<Source>, Option<OldDraft>)> {
    let mut attachments = Vec::new();
    for upload in input.attachments {
        let data = base64::engine::general_purpose::STANDARD
            .decode(upload.data.as_bytes())
            .map_err(|_| anyhow::anyhow!("attachment {} is not valid base64", upload.filename))?;
        attachments.push(OutgoingAttachment {
            filename: upload.filename,
            content_type: upload.content_type,
            data,
        });
    }
    for stored in input.stored_attachments {
        // Forwarded attachments may come from a folder shared with the user.
        let location = super::locate(state, session, &stored.folder)?;
        let (folder, message) = folder_view::message_by_uid(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            &location.folder,
            stored.uid,
        )?;
        let message = message
            .filter(|_| {
                let seen = stored.uidvalidity;
                seen.is_none_or(|seen| seen == folder.uidvalidity)
            })
            .ok_or_else(|| anyhow::anyhow!("the original message is gone"))?;
        let (meta, data) =
            rmail_common::signed::unseal(&rmail_common::maildir::read_message_file(&message.path)?)
                .attachment(stored.index)
                .ok_or_else(|| anyhow::anyhow!("the original attachment is gone"))?;
        attachments.push(OutgoingAttachment {
            filename: meta.filename,
            content_type: meta.content_type,
            data,
        });
    }
    let (from, mail_from) = sender(state, session, input.identity_id.as_deref())?;
    let mut message = Outgoing {
        from,
        to: input.to,
        cc: input.cc,
        bcc: input.bcc,
        subject: input.subject,
        text: input.text,
        in_reply_to: input.in_reply_to,
        references: input.references,
        attachments,
        ..Default::default()
    };
    if let Some(html) = input.html.filter(|html| !html.trim().is_empty()) {
        message.set_html(&html);
    }
    if let Some(entity) = input.entity {
        anyhow::ensure!(
            compose::valid_entity(&entity),
            "the signed or encrypted body is not one that can be sent as it is"
        );
        message.entity = Some(entity);
    }
    let draft = input.draft_uid.map(|uid| OldDraft {
        uid,
        uidvalidity: input.draft_uidvalidity,
    });
    Ok((message, mail_from, input.source, draft))
}

fn rejected(status: StatusCode, message: impl Into<String>) -> Response {
    (status, message.into()).into_response()
}

/// When a message asked to be held should go: `None` for now.
fn release_time(delay: Option<u32>, send_at: Option<i64>) -> Result<Option<i64>, String> {
    let now = chrono::Utc::now().timestamp();
    let at = match (delay, send_at) {
        (_, Some(at)) => at,
        (Some(delay), None) => now + i64::from(delay.min(compose_store::MAX_UNDO_SECONDS)),
        (None, None) => return Ok(None),
    };
    if at - now > hold::MAX_HOLD_SECONDS {
        return Err("messages can be scheduled at most 30 days ahead".to_string());
    }
    Ok((at > now).then_some(at))
}

#[derive(Serialize)]
struct Scheduled {
    id: String,
    send_at: i64,
    recipients: Vec<String>,
    subject: String,
    /// Why it was not sent (to everyone) in time, or may not have been.
    problem: Option<String>,
    /// It can still be taken back.
    cancellable: bool,
    /// It is sent, or may be, and would be sent again.
    stoppable: bool,
}

async fn send(app: State<Shared>, headers: HeaderMap, body: Body) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let body = match message_body::read(body, message_body::max_body_bytes()).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    // To its end, also when the page does not wait for it any longer: what is
    // out has to be in Sent, where whoever stopped waiting looks for it.
    match tokio::spawn(send_whole(state, session, body)).await {
        Ok(response) => response,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn send_whole(state: Shared, session: Session, body: message_body::MessageBody) -> Response {
    let Ok(input) = serde_json::from_slice::<ComposeRequest>(&body.bytes) else {
        return rejected(StatusCode::BAD_REQUEST, "invalid json");
    };
    let Some(address) = state.submission else {
        return rejected(
            StatusCode::CONFLICT,
            "sending is not set up on this server (no submission listener)",
        );
    };
    let release_at = match release_time(input.delay, input.send_at) {
        Ok(at) => at,
        Err(error) => return rejected(StatusCode::UNPROCESSABLE_ENTITY, error),
    };
    let wanted = Wanted::of(&input);
    let prepared = {
        let (state, session) = (state.clone(), session.clone());
        blocking(move || {
            let (message, mail_from, source, draft) = outgoing(&state, &session, input)?;
            let recipients = message.envelope_recipients()?;
            let wire = compose::build(&message, false, None)?;
            // What was chosen is done, or nothing is sent.
            let mut chosen = wanted.chosen;
            match chosen {
                Some(Noted::Choice(choice)) => draft_protection::check(&choice, &wire.bytes)?,
                Some(Noted::Unclear) => return Err(draft_protection::NotDone.into()),
                None => {}
            }
            let copy = compose::build(&message, true, Some(&wire.message_id))?;
            if let Some(draft) = &draft {
                let before = chosen_before(&state, &session, draft, &copy.bytes, &wanted)?;
                if let (None, Chosen::Here(there) | Chosen::Since(there)) = (chosen, before) {
                    if there.is_some_and(|noted| !noted.is_done(&wire.bytes)) {
                        return Err(NotSent::OldPage.into());
                    }
                    chosen = there;
                } else if let Some(theirs) = wanted.missed(before) {
                    return Err(NotSent::ChangedElsewhere(theirs).into());
                }
            }
            let named: Vec<String> = message
                .to
                .iter()
                .chain(&message.cc)
                .chain(&message.bcc)
                .cloned()
                .collect();
            Ok((
                recipients,
                mail_from,
                wire,
                copy,
                source,
                draft,
                named,
                message.subject,
                chosen,
            ))
        })
        .await
    };
    let (recipients, mail_from, wire, copy, source, draft, named, subject, chosen) = match prepared
    {
        Ok(prepared) => prepared,
        Err(error) => return not_composed(error),
    };
    if recipients.is_empty() {
        return rejected(
            StatusCode::UNPROCESSABLE_ENTITY,
            "add at least one recipient",
        );
    }
    if recipients.len() > MAX_RECIPIENTS {
        return rejected(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("at most {MAX_RECIPIENTS} recipients"),
        );
    }
    if wire.bytes.len() > max_message_bytes() {
        return rejected(StatusCode::PAYLOAD_TOO_LARGE, too_large("message"));
    }
    let rest = Rest {
        encrypted: draft_protection::is_encrypted(&wire.bytes),
        copy: copy.bytes,
        draft,
        sent_as: chosen,
        recipients: named,
        answered: source.map(|source| Answered {
            folder: source.folder,
            uid: source.uid,
            forwarded: source.kind == "forward",
        }),
    };
    let mut scheduled = None;
    if let Some(release_at) = release_at {
        let held = {
            let (state, session, recipients) = (state.clone(), session.clone(), recipients.clone());
            let (mail_from, data) = (mail_from.clone(), wire.bytes.clone());
            blocking(move || {
                if hold::count_for(&state.mail_root, &session.address)? >= hold::MAX_HELD_PER_USER {
                    anyhow::bail!("too many scheduled messages");
                }
                hold::hold(
                    &state.mail_root,
                    hold::Held {
                        user: session.address.clone(),
                        mail_from,
                        recipients,
                        release_at,
                        draft_protection: chosen.and_then(|chosen| match chosen {
                            Noted::Choice(choice) => Some(choice.to_string()),
                            Noted::Unclear => None,
                        }),
                        ..Default::default()
                    },
                    &data,
                )
            })
            .await
        };
        match held {
            Ok(held) => {
                scheduled = Some(Scheduled {
                    id: held.id,
                    send_at: held.release_at,
                    recipients: held.recipients,
                    subject,
                    problem: None,
                    cancellable: true,
                    stoppable: false,
                })
            }
            Err(error) => return not_composed(error),
        }
    } else if let Err(error) = crate::submit::submit_as(
        address,
        &state.mail_root,
        &session.address,
        &mail_from,
        &recipients,
        &wire.bytes,
    )
    .await
    {
        if crate::submit::is_busy(&error) {
            return busy::response();
        }
        return match error.downcast_ref::<crate::submit::Refused>() {
            Some(refused) => rejected(StatusCode::UNPROCESSABLE_ENTITY, refused.to_string()),
            None => rejected(StatusCode::BAD_GATEWAY, format!("{error:#}")),
        };
    }
    webmail_log!("info", if scheduled.is_some() { "message_scheduled" } else { "message_sent" }, { "address": session.address, "recipients": recipients.len(), "message_id": wire.message_id });
    // The message is out (or waiting): whatever is left is no failure to send.
    let held = scheduled.as_ref().map(|scheduled| scheduled.id.as_str());
    let done = after_sending::tidy(state, session, rest, held).await;
    Json(serde_json::json!({
        "message_id": wire.message_id,
        "saved_copy": done.copied,
        "draft_left": done.draft_left,
        "tidied_later": done.later,
        "scheduled": scheduled,
    }))
    .into_response()
}

/// The body the browser signs or encrypts for this request, with who it
/// goes to and who it is from (whose keys are needed).
async fn entity(app: State<Shared>, headers: HeaderMap, body: Body) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let body = match message_body::read(body, message_body::max_body_bytes()).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let Ok(mut input) = serde_json::from_slice::<ComposeRequest>(&body.bytes) else {
        return rejected(StatusCode::BAD_REQUEST, "invalid json");
    };
    input.entity = None;
    let result = blocking(move || {
        let (message, mail_from, _, _) = outgoing(&state, &session, input)?;
        let recipients = message.envelope_recipients()?;
        let entity = compose::body_entity(&message);
        anyhow::ensure!(
            entity.len() <= max_message_bytes(),
            "{}",
            too_large("message")
        );
        Ok(serde_json::json!({
            "entity": entity,
            "from": mail_from,
            "recipients": recipients,
        }))
    })
    .await;
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => not_composed(error),
    }
}

/// Why a message was not made from what the user wrote.
fn not_composed(error: anyhow::Error) -> Response {
    if let Some(NotSent::ChangedElsewhere(theirs)) = error.downcast_ref() {
        let body = serde_json::json!({
            "error": error.to_string(),
            "draft_protection": DraftProtection::of(*theirs, true),
        });
        return (StatusCode::CONFLICT, Json(body)).into_response();
    }
    busy::or(error, |error| {
        rejected(StatusCode::UNPROCESSABLE_ENTITY, format!("{error:#}"))
    })
}

async fn save_draft(app: State<Shared>, headers: HeaderMap, body: Body) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let body = match message_body::read(body, message_body::max_body_bytes()).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let Ok(mut input) = serde_json::from_slice::<ComposeRequest>(&body.bytes) else {
        return rejected(StatusCode::BAD_REQUEST, "invalid json");
    };
    let result = blocking(move || {
        // Drafts are kept as written; signing and encrypting is for sending,
        // and until then the draft says which.
        let wanted = Wanted::of(&input);
        let foreign = foreign_sender(&state, &session, &input)?;
        if foreign.is_some() {
            input.identity_id = None;
        }
        let (mut message, _, _, previous) = outgoing(&state, &session, input)?;
        message.draft_from = foreign;
        message.entity = None;
        let mut draft = compose::build(&message, true, None)?.bytes;
        let (mut chosen, mut missed) = (wanted.chosen, None);
        if let Some(previous) = &previous {
            let before = chosen_before(&state, &session, previous, &draft, &wanted)?;
            missed = wanted.missed(before);
            // Kept until the user has seen it, or for good when the page
            // cannot show it.
            chosen = match (chosen, before) {
                (None, Chosen::Here(there) | Chosen::Since(there)) => there,
                (chosen, _) => missed.or(chosen),
            };
        }
        if let Some(chosen) = chosen {
            draft = draft_protection::with(draft, chosen);
        }
        if draft.len() > max_message_bytes() {
            anyhow::bail!(too_large("draft"));
        }
        let (folder, uid) = store_draft(&state.mail_root, &session, &draft)?;
        if let Some(previous) = previous {
            let drafts = Drafts {
                root: &state.mail_root,
                domain: &session.domain,
                local: &session.localpart,
                folder: &folder,
            };
            let _ = previous.delete(drafts, None);
        }
        Ok((folder, uid, missed))
    })
    .await;
    match result {
        Ok((folder, uid, missed)) => Json(serde_json::json!({
            "folder": folder,
            "uid": uid,
            "changed_elsewhere": missed.map(|theirs| DraftProtection::of(theirs, true)),
        }))
        .into_response(),
        Err(error) if error.to_string().contains("larger than") => {
            rejected(StatusCode::PAYLOAD_TOO_LARGE, error.to_string())
        }
        Err(error) => internal_error(error),
    }
}

/// Put a message in Drafts. Returns the folder and UID.
fn store_draft(
    root: &std::path::Path,
    session: &Session,
    draft: &[u8],
) -> anyhow::Result<(String, u64)> {
    let (domain, local) = (&session.domain, &session.localpart);
    let folder = special_folder(root, domain, local, "\\Drafts", "Drafts")?;
    let stored = imap_state::append_message(
        root,
        domain,
        local,
        &folder,
        draft,
        vec!["\\Draft".to_string(), "\\Seen".to_string()],
    )?;
    let drafts = Drafts {
        root,
        domain,
        local,
        folder: &folder,
    };
    // The draft is there and says it itself.
    if let Err(error) = draft_choices::remember(drafts, stored, draft) {
        webmail_log!("warn", "draft_choice_not_kept", { "error": format!("{error:#}") });
    }
    Ok((folder, stored.1))
}

// ---------------------------------------------------------------------------
// Scheduled messages

/// The signed-in user's waiting messages, soonest first, with those that
/// are only sent again or that they could not be told about.
async fn scheduled(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let mut out = Vec::new();
        for held in hold::waiting_for(&state.mail_root, &session.address)? {
            let subject = hold::message(&state.mail_root, &held.id)?
                .map(|data| rmail_common::mime::parse_message(&data).subject)
                .unwrap_or_default();
            out.push(Scheduled {
                problem: problem(&held),
                cancellable: !held.may_be_sent(),
                stoppable: held.may_be_sent() && !held.recipients.is_empty(),
                id: held.id,
                send_at: held.scheduled_for.unwrap_or(held.release_at),
                recipients: held
                    .unreported
                    .into_iter()
                    .map(|failed| failed.address)
                    .chain(held.recipients)
                    .collect(),
                subject,
            });
        }
        Ok(out)
    })
    .await;
    match result {
        Ok(list) => Json(list).into_response(),
        Err(error) => internal_error(error),
    }
}

/// A due message nobody tried to send by then points to a problem with the
/// server. A user with many of them has to wait a while (`hold::Releaser`).
const LATE_SECONDS: i64 = 15 * 60;

/// What the sender should know about a scheduled message that is late.
fn problem(held: &hold::Held) -> Option<String> {
    if !held.unreported.is_empty() {
        let failed: Vec<String> = held
            .unreported
            .iter()
            .map(|failed| format!("{}: {}", failed.address, failed.reason))
            .collect();
        let not_sent = if held.unreported.iter().any(|failed| failed.maybe_sent) {
            "May not have been sent"
        } else {
            "Not sent"
        };
        return Some(format!(
            "{not_sent} to {}. The notice about it could not be stored in your mailbox, which may be full.",
            failed.join("; ")
        ));
    }
    if held.unconfirmed > 0 && !held.recipients.is_empty() {
        return Some(
            "May have been sent: there is no confirmation yet. Without one it is sent again \
             later, unless you stop it."
                .to_string(),
        );
    }
    let Some(error) = &held.last_error else {
        // Nobody tried, or what happened cannot be written down.
        let late = chrono::Utc::now().timestamp() - held.release_at;
        return (late > LATE_SECONDS).then(|| {
            "Not sent: the server is not sending scheduled messages. Please tell its administrator."
                .to_string()
        });
    };
    Some(if held.partly_sent {
        format!("Sent to the others. For these it will be tried again: {error}")
    } else {
        format!("Not sent yet; it will be tried again: {error}")
    })
}

/// The Message-ID header of a message, if any.
fn message_id_of(data: &[u8]) -> String {
    rmail_common::mime::parse_message(data)
        .message_id
        .trim()
        .to_string()
}

/// Stop a waiting message and turn it back into a draft: its Sent copy
/// (which keeps Bcc) moves to Drafts. Answers with the draft's location.
async fn cancel_scheduled(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        let root = &state.mail_root;
        if !is_theirs(root, &id, &session) {
            return Ok(Err(StatusCode::NOT_FOUND.into_response()));
        }
        // While it is claimed the worker cannot send it. Before that it may
        // have, which the claimed entry says.
        let claim = match hold::Claim::take(root, &id)? {
            hold::Taken::Claimed(claim) if claim.held.may_be_sent() => {
                return Ok(Err(conflict(ALREADY_SENT)));
            }
            hold::Taken::Claimed(claim) => claim,
            hold::Taken::Busy => return Ok(Err(conflict(BEING_SENT))),
            hold::Taken::Gone => {
                return Ok(Err(conflict("the message is not scheduled any more")));
            }
        };
        if claim.data.is_empty() {
            anyhow::bail!("the message is missing on the server");
        }
        // The copy with its Bcc may not be in Sent yet. Until this is done
        // nobody else puts it there.
        let waiting = after_sending::waiting(&id);
        let mut rest = waiting.as_ref().map(|waiting| after_sending::lock(waiting));
        let copy = rest.as_deref().and_then(Option::as_ref);
        let copy = copy.map(|rest| &rest.copy[..]);
        // Without room for the draft it stays scheduled.
        let draft = back_to_drafts(root, &session, &claim, copy.filter(|copy| !copy.is_empty()))?;
        if let Some(rest) = rest.as_deref_mut().and_then(Option::as_mut) {
            // What is left to do is to remove the draft it was before.
            rest.copy.clear();
        }
        claim.remove()?;
        Ok(Ok(draft))
    })
    .await;
    match result {
        Ok(Ok((folder, uid))) => {
            Json(serde_json::json!({ "folder": folder, "uid": uid })).into_response()
        }
        Ok(Err(refusal)) => refusal,
        Err(error) => internal_error(error),
    }
}

const ALREADY_SENT: &str = "the message has already been sent";
const BEING_SENT: &str = "the message is being sent right now";

fn conflict(reason: &str) -> Response {
    rejected(StatusCode::CONFLICT, reason)
}

fn is_theirs(root: &std::path::Path, id: &str, session: &Session) -> bool {
    hold::get(root, id)
        .ok()
        .flatten()
        .is_some_and(|held| held.user == session.address)
}

/// Do not send a message again that may have been sent.
async fn stop_scheduled(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let result = blocking(move || {
        if !is_theirs(&state.mail_root, &id, &session) {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        Ok(match hold::stop_sending(&state.mail_root, &id)? {
            Some(true) => StatusCode::NO_CONTENT.into_response(),
            Some(false) => conflict("the message has not been sent yet"),
            None => conflict(BEING_SENT),
        })
    })
    .await;
    result.unwrap_or_else(internal_error)
}

/// Make a draft of a message taken back, from its Sent copy if there is one:
/// `copy` when that is not in Sent yet. It says how it was to be protected, as
/// it was before. Returns the folder and UID.
fn back_to_drafts(
    root: &std::path::Path,
    session: &Session,
    claim: &hold::Claim,
    copy: Option<&[u8]>,
) -> anyhow::Result<(String, u64)> {
    let (domain, local) = (&session.domain, &session.localpart);
    let message_id = message_id_of(&claim.data);
    let sent = special_folder(root, domain, local, "\\Sent", "Sent")?;
    let (_, messages) = imap_state::load_folder(root, domain, local, &sent)?;
    let in_sent = messages.iter().rev().take(SENT_SEARCH).find_map(|message| {
        let bytes = rmail_common::maildir::read_message_file(&message.path).ok()?;
        (!message_id.is_empty() && message_id_of(&bytes) == message_id)
            .then_some((message.uid, bytes))
    });
    let mut draft = in_sent
        .as_ref()
        .map(|(_, bytes)| &bytes[..])
        .or(copy)
        .unwrap_or(&claim.data)
        .to_vec();
    if let Some(chosen) = &claim.held.draft_protection {
        let chosen = chosen.parse().map_or(Noted::Unclear, Noted::Choice);
        draft = draft_protection::with(draft, chosen);
    }
    let stored = store_draft(root, session, &draft)?;
    if let Some((sent_uid, _)) = in_sent {
        let _ = imap_state::delete_message_by_uid(root, domain, local, &sent, sent_uid);
    }
    Ok(stored)
}

// ---------------------------------------------------------------------------
// Identities, signatures and preferences

#[derive(Serialize)]
struct IdentityView {
    id: String,
    name: String,
    email: String,
    text_signature: String,
    html_signature: String,
}

async fn identities(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match blocking(move || load_identities(&state, &session)).await {
        Ok(list) => Json(
            list.into_iter()
                .map(|identity| IdentityView {
                    id: identity.id,
                    name: identity.name,
                    email: identity.email,
                    text_signature: identity.text_signature,
                    html_signature: identity.html_signature,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => internal_error(error),
    }
}

#[derive(Deserialize)]
struct IdentityUpdate {
    #[serde(default)]
    name: String,
    #[serde(default)]
    text_signature: String,
    #[serde(default)]
    html_signature: String,
}

/// Clean a signature: HTML through the compose cleaner (images may stay
/// inline), and the text taken from it when there is HTML.
fn clean_signature(text: &str, html: &str) -> Result<(String, String), &'static str> {
    let html = compose_html::clean(
        html,
        compose_html::Options {
            remote_images: true,
            data_images: DataImages::Keep,
        },
    )
    .html;
    let html = if compose_html::to_text(&html).trim().is_empty() && !html.contains("<img") {
        String::new()
    } else {
        html
    };
    let text = if html.is_empty() {
        text.replace("\r\n", "\n").trim_end().to_string()
    } else {
        compose_html::to_text(&html).trim_end().to_string()
    };
    if html.len() > MAX_SIGNATURE_BYTES || text.len() > MAX_SIGNATURE_BYTES {
        return Err("the signature is too large (images count too)");
    }
    Ok((text, html))
}

async fn update_identity(
    app: State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(input) = serde_json::from_slice::<IdentityUpdate>(&body) else {
        return rejected(StatusCode::BAD_REQUEST, "invalid json");
    };
    let (text, html) = match clean_signature(&input.text_signature, &input.html_signature) {
        Ok(cleaned) => cleaned,
        Err(error) => return rejected(StatusCode::PAYLOAD_TOO_LARGE, error),
    };
    let name: String = input
        .name
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let result = blocking(move || {
        let conn =
            rmail_common::jmap::store::open(&state.mail_root, &session.domain, &session.localpart)?;
        identity::list(&conn, &session.address)?;
        identity::update_signature(&conn, &id, name.trim(), &text, &html)
    })
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => internal_error(error),
    }
}

async fn compose_settings(app: State<Shared>, headers: HeaderMap) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    match blocking(move || {
        let prefs = compose_store::prefs(&state.mail_root, &session.domain, &session.localpart)?;
        // Whether writing suggestions can be offered, and where the draft
        // would go; the endpoint's key and full URL stay on the server.
        let config = rmail_common::settings::open(&state.db_path)
            .and_then(|conn| rmail_common::settings::compose_ai(&conn))
            .unwrap_or_default();
        Ok(ComposeSettings {
            ai: AiAvailability {
                available: config.available(),
                provider: config.available().then(|| config.host()).flatten(),
            },
            max_attachment_bytes: max_attachment_bytes(),
            prefs,
        })
    })
    .await
    {
        Ok(settings) => Json(settings).into_response(),
        Err(error) => internal_error(error),
    }
}

#[derive(Serialize)]
struct AiAvailability {
    available: bool,
    /// Host name of the AI service, told to users when they opt in.
    provider: Option<String>,
}

#[derive(Serialize)]
struct ComposeSettings {
    #[serde(flatten)]
    prefs: compose_store::Prefs,
    ai: AiAvailability,
    /// What the attachments of one message may add up to.
    max_attachment_bytes: usize,
}

async fn save_compose_settings(app: State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(prefs) = serde_json::from_slice::<compose_store::Prefs>(&body) else {
        return rejected(StatusCode::BAD_REQUEST, "invalid json");
    };
    match blocking(move || {
        compose_store::set_prefs(&state.mail_root, &session.domain, &session.localpart, prefs)
    })
    .await
    {
        Ok(prefs) => Json(prefs).into_response(),
        Err(error) => internal_error(error),
    }
}

#[derive(Deserialize)]
struct ContactQuery {
    #[serde(default)]
    q: String,
}

/// People to suggest while typing an address.
async fn contacts(
    app: State<Shared>,
    headers: HeaderMap,
    Query(query): Query<ContactQuery>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let needle: String = query.q.chars().take(100).collect();
    match blocking(move || {
        compose_store::suggestions(
            &state.mail_root,
            &session.domain,
            &session.localpart,
            &needle,
            MAX_SUGGESTIONS,
        )
    })
    .await
    {
        Ok(list) => Json(list).into_response(),
        Err(error) => internal_error(error),
    }
}

#[derive(Deserialize)]
struct SourceQuery {
    #[serde(default)]
    remote_content: Option<String>,
}

/// A stored message's HTML body cleaned for the editor (a quote, a
/// forward, or a draft to continue): inline images as data URLs, remote
/// images only when the user chose to load them.
async fn compose_source(
    app: State<Shared>,
    headers: HeaderMap,
    Path((folder, uid)): Path<(String, String)>,
    Query(query): Query<SourceQuery>,
) -> Response {
    let state = app.0;
    let session = match Session::signed_in(&state, &headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Ok(uid) = uid.parse::<u64>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let remote_images = query.remote_content.as_deref() == Some("1");
    let result = blocking(move || {
        let location = super::locate(&state, &session, &folder)?;
        let (_, messages) = imap_state::load_folder(
            &state.mail_root,
            &location.domain,
            &location.localpart,
            &location.folder,
        )?;
        let message = messages
            .into_iter()
            .find(|message| message.uid == uid)
            .ok_or_else(|| anyhow::anyhow!("no such message"))?;
        let bytes = rmail_common::maildir::read_message_file(&message.path)?;
        let content = rmail_common::signed::unseal(&bytes).message;
        let parsed = rmail_common::mime::parse_message(&content);
        Ok(
            rmail_common::mime::display_html(&content, &parsed).map(|html| {
                compose_html::clean(
                    &html,
                    compose_html::Options {
                        remote_images,
                        data_images: DataImages::Keep,
                    },
                )
                .html
                .trim()
                .to_string()
            }),
        )
    })
    .await;
    match result {
        Ok(html) => Json(serde_json::json!({ "html": html })).into_response(),
        Err(error) => busy::or(error, |_| StatusCode::NOT_FOUND),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_times_are_bounded() {
        let now = chrono::Utc::now().timestamp();
        assert_eq!(release_time(None, None), Ok(None));
        let undo = release_time(Some(10), None).unwrap().unwrap();
        assert!((now + 9..=now + 11).contains(&undo));
        let capped = release_time(Some(100_000), None).unwrap().unwrap();
        assert!(capped <= now + 61);
        assert_eq!(release_time(None, Some(now - 100)), Ok(None), "past is now");
        assert!(release_time(None, Some(now + 40 * 86400)).is_err());
    }

    #[test]
    fn signatures_are_cleaned() {
        let (text, html) = clean_signature(
            "ignored",
            "<div><b>Ann</b> | <a href=\"https://example.test\" onclick=\"x()\">example.test</a></div><script>x()</script>",
        )
        .unwrap();
        assert_eq!(
            html,
            "<div><b>Ann</b> | <a href=\"https://example.test\">example.test</a></div>"
        );
        assert_eq!(text, "Ann | example.test <https://example.test>");
        let (text, html) = clean_signature("Ann\r\nExample\r\n", "<div><br></div>").unwrap();
        assert_eq!((text.as_str(), html.as_str()), ("Ann\nExample", ""));
        assert!(clean_signature("x".repeat(MAX_SIGNATURE_BYTES + 1).as_str(), "").is_err());
    }
}
