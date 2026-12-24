//! CalDAV scheduling (RFC 6638): the server sends the invitations,
//! updates, cancellations and replies that changes to events imply, and
//! answers free-busy queries posted to the outbox.
//!
//! - Recipients with an account in the sender's domain get the message in
//!   their schedule inbox and their calendar copy updated at once.
//! - Everyone else gets an iMIP email (RFC 6047) through this server's
//!   submission service, with its checks and limits; replies from them
//!   come back by email, where smtpd puts them in the organizer's schedule
//!   inbox and applies those it can vouch for (`dav::imip`).
//! - Each attendee gets only the instances they are invited to
//!   (`itip::attendee_view`).
//! - Accounts in other domains on this server are reached by email too, so
//!   one domain cannot write into another's calendars or read its
//!   free-busy times, unless an administrator shares that domain's
//!   free-busy times with the whole server (`directory::freebusy_shared`).
//! - The stored copy records each recipient's `SCHEDULE-STATUS`.
//! - A change in a calendar shared with read-write access is scheduled as
//!   the calendar's owner (RFC 6638 3.2), whoever makes it: the owner is
//!   the organizer or attendee the event names, so messages come from the
//!   owner's address. Granting read-write access thus lets the sharee
//!   invite and answer in the owner's name for that calendar's events, as
//!   a delegate. Recipients still apply a message only when it comes from
//!   their copy's organizer.
//! - Clients move an event by storing it in the new calendar and then
//!   deleting the old copy, so an account can hold the same event twice.
//!   The people involved know the copy written last ([`standing`]): a change
//!   sends what differs between that copy before and after it, so a move
//!   says nothing and deleting the last copy cancels as ever. MOVE and COPY
//!   themselves never schedule (RFC 6638 3.2.3.3, 3.2.3.4).
//! - An account is also the calendar user of its aliases that deliver only
//!   to it (`db::calendar_addresses`): an event naming the alias is
//!   scheduled under the alias, and email for it is sent from the alias.

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use rmail_common::dav::itip::{self, Message, Method, Role};
use rmail_common::dav::store::{
    self, Collection, Deleted, Kind, Object, Precondition, Prepared, PutError, ScheduleTag, Stored,
};
use rmail_common::dav::{recur, text};
use rmail_common::db;
use rmail_common::sqlite_pool::SqliteConnection;
use rusqlite::Connection;

use super::xml::{self, ROOT_NAMESPACES};
use super::{Dav, Target, status, xml_response};
use crate::busy;
use crate::jmap::User;
use crate::submit::{Refused, RefusedRecipient, Unconfirmed};

type App = std::sync::Arc<crate::api::AppState>;

/// The most recipients one change schedules for; the rest are refused.
const MAX_RECIPIENTS: usize = 100;

/// The longest free-busy query, in seconds.
const MAX_FREEBUSY_RANGE: i64 = 400 * 86_400;

/// Where a recipient's scheduling messages go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Route {
    /// An account in the sender's domain: straight into its calendars.
    Local(User),
    /// By email.
    Email,
    /// Not deliverable, with the `SCHEDULE-STATUS` code.
    Refused(&'static str),
}

impl Route {
    fn status(&self) -> &'static str {
        match self {
            Route::Local(_) => "1.2",
            Route::Email => "1.1",
            Route::Refused(code) => code,
        }
    }
}

/// A message and where each of its recipients gets it.
pub(crate) struct Outgoing {
    /// The calendar user it is from: the owner of the calendar changed.
    sender: User,
    /// The address it is from: the sender's own or one of its aliases.
    from: String,
    message: Message,
    routes: Vec<(String, Route)>,
}

/// The databases a change already has open, by account. Its messages use them
/// again: they often come back to where it was made, as a room's answer does,
/// and a change that waited for a second connection to a database while it held
/// one could be waiting for others that do the same.
#[derive(Clone, Copy)]
pub(crate) struct Opened<'a> {
    address: &'a str,
    conn: &'a Connection,
    outer: Option<&'a Opened<'a>>,
}

impl<'a> Opened<'a> {
    pub fn new(owner: &'a User, conn: &'a Connection) -> Self {
        Self {
            address: &owner.address,
            conn,
            outer: None,
        }
    }

    fn within(self, outer: Option<&'a Opened<'a>>) -> Self {
        Self { outer, ..self }
    }

    fn of(&self, account: &User) -> Option<&'a Connection> {
        if self.address == account.address {
            return Some(self.conn);
        }
        self.outer.and_then(|outer| outer.of(account))
    }
}

fn open(app: &App, account: &User) -> anyhow::Result<SqliteConnection> {
    rmail_common::jmap::store::open(&app.mail_root, &account.domain, &account.localpart)
}

/// The calendar addresses of `user`, its own first.
pub(super) fn addresses(app: &App, user: &User) -> anyhow::Result<Vec<String>> {
    let addresses = busy::optional(db::calendar_addresses(&app.db_path, &user.address))?;
    Ok(addresses.unwrap_or_else(|| vec![user.address.clone()]))
}

/// The address of `addresses` an event involves the user under, now or
/// before the change.
fn acting_address<'a>(
    addresses: &'a [String],
    calendar: &text::Component,
    previous: Option<&text::Component>,
) -> &'a str {
    let involved = |calendar: &text::Component| {
        itip::own_address(calendar, addresses)
            .filter(|address| itip::role(calendar, address) != Role::None)
    };
    involved(calendar)
        .or_else(|| previous.and_then(involved))
        .or(addresses.first().map(String::as_str))
        .unwrap_or_default()
}

fn same_domain(user: &User, domain: &str) -> bool {
    user.domain.eq_ignore_ascii_case(domain)
}

/// The account in `sender`'s domain an address reaches, directly or as an
/// alias with one target.
fn local_account(app: &App, sender: &User, address: &str) -> anyhow::Result<Option<User>> {
    Ok(account_here(app, address)?.filter(|user| same_domain(sender, &user.domain)))
}

/// The account `address` (or its single-target alias) reaches on this
/// server, in any domain.
fn account_here(app: &App, address: &str) -> anyhow::Result<Option<User>> {
    let canonical =
        |address: &str| rmail_common::domain::canonicalize_mailbox_address(address).ok();
    // Not here is what makes a message go out by mail.
    let stored = |address: &str| -> anyhow::Result<Option<String>> {
        Ok(busy::optional(db::mailbox_address(&app.db_path, address))?.flatten())
    };
    let Some(address) = canonical(address) else {
        return Ok(None);
    };
    let mut target = stored(&address)?;
    if target.is_none() {
        let targets = busy::optional(db::get_alias_targets(&app.db_path, &address))?.flatten();
        if let Some([one]) = targets.as_deref()
            && let Some(one) = canonical(one)
        {
            target = stored(&one)?;
        }
    }
    let Some(target) = target else {
        return Ok(None);
    };
    Ok(target.rsplit_once('@').map(|(localpart, domain)| User {
        address: target.clone(),
        domain: domain.to_string(),
        localpart: localpart.to_string(),
    }))
}

/// An account whose free-busy times `sender` may see: in its domain, or
/// in a domain that shares them with the whole server.
fn freebusy_account(dav: &Dav, sender: &User, address: &str) -> anyhow::Result<Option<User>> {
    let app = &dav.app;
    let Some(user) = account_here(app, address)? else {
        return Ok(None);
    };
    if same_domain(sender, &user.domain)
        || rmail_common::directory::freebusy_shared(&app.db_path, &user.domain)?
    {
        return Ok(Some(user));
    }
    Ok(None)
}

fn route(app: &App, sender: &User, address: &str) -> anyhow::Result<Route> {
    if let Some(user) = local_account(app, sender, address)? {
        return Ok(Route::Local(user));
    }
    Ok(if app.submission.is_some() {
        Route::Email
    } else {
        // Sending is off on this server.
        Route::Refused("5.1")
    })
}

/// Send scheduling messages (a proposal, a declined proposal) as `owner`,
/// from whichever of its addresses the event names. `conn` is the owner's
/// database.
pub(crate) fn send(
    app: &App,
    owner: &User,
    conn: &Connection,
    from: &str,
    messages: Vec<Message>,
) -> anyhow::Result<()> {
    let own = addresses(app, owner)?;
    let outgoing = plan(app, owner, from, &own, messages)?;
    deliver(app, outgoing, &Opened::new(owner, conn));
    Ok(())
}

fn plan(
    app: &App,
    sender: &User,
    from: &str,
    own: &[String],
    messages: Vec<Message>,
) -> anyhow::Result<Vec<Outgoing>> {
    let mut budget = MAX_RECIPIENTS;
    messages
        .into_iter()
        .map(|message| {
            let routes = message
                .recipients
                .iter()
                .filter(|recipient| !own.iter().any(|own| own.eq_ignore_ascii_case(recipient)))
                .map(|recipient| {
                    let route = if budget == 0 {
                        Route::Refused("5.1")
                    } else if matches!(message.method, Method::Counter | Method::DeclineCounter) {
                        // Proposals go by email even inside the domain: the
                        // person deciding sees them in their mail (webmail
                        // shows them as a card), and delivery also files
                        // them in the schedule inbox for calendar apps.
                        budget -= 1;
                        if app.submission.is_some() {
                            Route::Email
                        } else {
                            Route::Refused("5.1")
                        }
                    } else {
                        budget -= 1;
                        route(app, sender, recipient)?
                    };
                    Ok((recipient.clone(), route))
                })
                .collect::<anyhow::Result<_>>()?;
            Ok(Outgoing {
                sender: sender.clone(),
                from: from.to_string(),
                message,
                routes,
            })
        })
        .collect()
}

/// An event's copy that the people it involves know of.
struct Standing {
    /// Where it is, to tell whether a change touches it.
    collection: i64,
    name: String,
    calendar: text::Component,
}

/// The copy last written of those in which the event is a scheduling object
/// of the calendar user at `own`; `copies` has the newest first.
fn standing(
    own: &[String],
    copies: &[(Collection, Object)],
    except: Option<(i64, &str)>,
) -> Option<Standing> {
    copies
        .iter()
        .filter(|(collection, object)| except != Some((collection.id, object.name.as_str())))
        .find_map(|(collection, object)| {
            let calendar = text::parse(&object.data).ok()?;
            involves(&calendar, own).then(|| Standing {
                collection: collection.id,
                name: object.name.clone(),
                calendar,
            })
        })
}

/// Whether the event is a scheduling object of the calendar user at `own`.
fn involves(calendar: &text::Component, own: &[String]) -> bool {
    own.iter()
        .any(|address| itip::role(calendar, address) != Role::None)
}

/// The messages a change from one version of an event to another sends, the
/// address they are from, and the property that takes their statuses.
fn messages_between<'a>(
    own: &'a [String],
    before: Option<&text::Component>,
    after: Option<&text::Component>,
) -> (Vec<Message>, &'a str, &'static str) {
    let Some(present) = after.or(before) else {
        return (Vec::new(), "", "ATTENDEE");
    };
    let user = acting_address(own, present, before);
    let organizes = |calendar: Option<&text::Component>| {
        calendar.is_some_and(|calendar| itip::role(calendar, user) == Role::Organizer)
    };
    if organizes(before) || organizes(after) {
        (
            itip::organizer_messages(before, after, user),
            user,
            "ATTENDEE",
        )
    } else {
        (
            itip::attendee_reply(before, after, user)
                .into_iter()
                .collect(),
            user,
            "ORGANIZER",
        )
    }
}

/// What a PUT of calendar data stores and which messages it sends as
/// `owner`, the calendar's owner, given the version it replaces (inside
/// the write transaction).
fn prepare_put(
    app: &App,
    owner: &User,
    conn: &Connection,
    place: (i64, &str),
    current: Option<&Object>,
    data: &str,
) -> anyhow::Result<(Prepared, Vec<Outgoing>)> {
    let unchanged = |schedule_tag| Prepared {
        data: data.to_string(),
        schedule_tag,
    };
    // Invalid data is refused by the store.
    let Ok(mut calendar) = text::parse(data) else {
        return Ok((unchanged(ScheduleTag::None), Vec::new()));
    };
    let own = addresses(app, owner)?;
    let uid = uid_of(&calendar);
    let replaces_another = current.is_some_and(|object| object.uid != uid);
    let (mut before, other) = if replaces_another {
        let before = current
            .and_then(|object| text::parse(&object.data).ok())
            .filter(|calendar| involves(calendar, &own));
        (before, None)
    } else {
        let copies = match &uid {
            Some(uid) => store::copies(conn, uid)?,
            None => Vec::new(),
        };
        (
            standing(&own, &copies, None).map(|copy| copy.calendar),
            standing(&own, &copies, Some(place)).map(|copy| copy.calendar),
        )
    };
    let involved = involves(&calendar, &own);
    if !involved && before.is_none() {
        let prepared = if itip::strip_force_send(&mut calendar) {
            Prepared {
                data: calendar.to_text(),
                schedule_tag: ScheduleTag::None,
            }
        } else {
            unchanged(ScheduleTag::None)
        };
        return Ok((prepared, Vec::new()));
    }
    // Another name for the same time zone is no change to tell anyone of.
    if let Some(before) = &mut before {
        crate::eas::zone::follow_names(before, &calendar);
    }
    let mut changed = false;
    // Clients raise SEQUENCE when only a reminder changed, too.
    if let Some(before) = &before
        && own
            .iter()
            .any(|address| itip::role(&calendar, address) == Role::Organizer)
    {
        changed = itip::keep_sequence(before, &mut calendar);
    }
    // A copy stored without the guests takes nothing from one that still has
    // them.
    let after = match &other {
        Some(other) if !involved => other,
        _ => &calendar,
    };
    let (messages, user, property) = messages_between(&own, before.as_ref(), Some(after));
    // Only now: it decides who gets a message.
    changed |= itip::strip_force_send(&mut calendar);
    let outgoing = plan(app, owner, user, &own, messages)?;
    let statuses = outgoing
        .iter()
        .flat_map(|outgoing| &outgoing.routes)
        .map(|(to, route)| (to.clone(), route.status().to_string()))
        .collect::<Vec<_>>();
    if !statuses.is_empty() {
        itip::set_statuses(&mut calendar, property, &statuses);
        changed = true;
    }
    let tag = if involved {
        ScheduleTag::New
    } else {
        ScheduleTag::None
    };
    let prepared = if changed {
        Prepared {
            data: calendar.to_text(),
            schedule_tag: tag,
        }
    } else {
        unchanged(tag)
    };
    Ok((prepared, outgoing))
}

/// The messages deleting one of an event's `copies` sends: cancellations
/// from the organizer, a decline from an attendee. When another copy is
/// left, only what the people involved lose or see change by that; `owner`
/// is the calendar's owner.
fn prepare_delete(
    app: &App,
    owner: &User,
    copies: &[(Collection, Object)],
    place: (i64, &str),
) -> anyhow::Result<Vec<Outgoing>> {
    let own = addresses(app, owner)?;
    let Some(before) = standing(&own, copies, None) else {
        return Ok(Vec::new());
    };
    if (before.collection, before.name.as_str()) != place {
        return Ok(Vec::new());
    }
    let after = standing(&own, copies, Some(place));
    let (messages, user, _) = messages_between(
        &own,
        Some(&before.calendar),
        after.as_ref().map(|copy| &copy.calendar),
    );
    plan(app, owner, user, &own, messages)
}

/// Send what a stored change implies. The change stays stored whatever becomes
/// of its messages, and nobody makes it again, so a message that cannot be
/// delivered now is not dropped: it is kept and mailed later, or the sender is
/// told who did not get it.
fn deliver(app: &App, outgoing: Vec<Outgoing>, opened: &Opened<'_>) {
    for outgoing in outgoing {
        let Outgoing {
            sender,
            from,
            message,
            routes,
        } = &outgoing;
        let mut undelivered = Undelivered::default();
        let mut by_email = Vec::new();
        for (recipient, route) in routes {
            match route {
                Route::Local(account) => {
                    if let Err(error) = deliver_local(app, from, account, message, opened) {
                        webmail_log!("warn", "scheduling_delivery_failed", {
                            "recipient": account.address,
                            "error": format!("{error:#}")
                        });
                        undelivered.here(app, recipient, account);
                    }
                }
                Route::Email => by_email.push(recipient.clone()),
                Route::Refused(_) => {}
            }
        }
        if !by_email.is_empty() {
            match send_email(app, sender, from, message, &by_email) {
                Ok(refused) => undelivered.refused(refused),
                Err(error) => {
                    webmail_log!("warn", "scheduling_mail_failed", {
                        "sender": sender.address,
                        "error": format!("{error:#}")
                    });
                    undelivered.by_mail(&by_email, error);
                }
            }
        }
        undelivered.settle(app, &outgoing);
    }
}

/// Who a scheduling message did not reach.
#[derive(Default)]
struct Undelivered {
    /// It is mailed to them later.
    later: Vec<String>,
    /// They do not get it, and why.
    never: Vec<(String, String)>,
}

impl Undelivered {
    /// `recipient` is `account` on this server, whose calendar could not be
    /// used. A person gets the message by mail. A room answers only what is
    /// put in its calendar, so mail to it would never be answered.
    fn here(&mut self, app: &App, recipient: &str, account: &User) {
        match rmail_common::resources::kind_of(&app.db_path, &account.address) {
            Ok(None) => self.later.push(recipient.to_string()),
            _ => self.never.push((
                recipient.to_string(),
                "The calendar was busy. A room or other resource is told when you take it off \
                 the event and add it again."
                    .to_string(),
            )),
        }
    }

    fn refused(&mut self, refused: Vec<RefusedRecipient>) {
        for one in refused {
            if one.is_temporary() {
                self.later.push(one.address);
            } else {
                let reason = format!("{} {}", one.code, one.text);
                self.never.push((one.address, reason));
            }
        }
    }

    /// Mail to `recipients` failed as a whole.
    fn by_mail(&mut self, recipients: &[String], error: anyhow::Error) {
        let error = match error.downcast::<Refused>() {
            Ok(refused) if !refused.recipients.is_empty() => {
                return self.refused(refused.recipients);
            }
            Ok(refused) if refused.is_temporary() => None,
            Ok(refused) => Some(refused.to_string()),
            // Sending it again might deliver it twice.
            Err(error) if error.is::<Unconfirmed>() => Some(error.to_string()),
            Err(_) => None,
        };
        match error {
            None => self.later.extend_from_slice(recipients),
            Some(reason) => {
                let each = recipients.iter().map(|one| (one.clone(), reason.clone()));
                self.never.extend(each);
            }
        }
    }

    fn settle(mut self, app: &App, outgoing: &Outgoing) {
        let Outgoing {
            sender,
            from,
            message,
            ..
        } = outgoing;
        if !self.later.is_empty() {
            match keep(app, sender, from, message, &self.later) {
                Ok(()) => webmail_log!("info", "scheduling_message_kept", {
                    "sender": sender.address,
                    "recipients": self.later
                }),
                Err(error) => {
                    webmail_log!("warn", "scheduling_message_not_kept", {
                        "sender": sender.address,
                        "error": format!("{error:#}")
                    });
                    let reason = "The mailbox could not be reached.".to_string();
                    let each = self.later.drain(..).map(|one| (one, reason.clone()));
                    self.never.extend(each);
                }
            }
        }
        if !self.never.is_empty()
            && let Err(error) = tell(app, sender, message, &self.never)
        {
            webmail_log!("error", "scheduling_failure_not_told", {
                "sender": sender.address,
                "recipients": self.never.iter().map(|(address, _)| address).collect::<Vec<_>>(),
                "error": format!("{error:#}")
            });
        }
    }
}

/// Have the message mailed to `recipients` as soon as that works. The sender
/// hears of it if it never does.
fn keep(
    app: &App,
    account: &User,
    sender: &str,
    message: &Message,
    recipients: &[String],
) -> anyhow::Result<()> {
    if app.submission.is_none() {
        anyhow::bail!("sending is off");
    }
    let held = rmail_common::hold::Held {
        user: account.address.clone(),
        mail_from: sender.to_string(),
        recipients: recipients.to_vec(),
        release_at: chrono::Utc::now().timestamp(),
        ..Default::default()
    };
    let email = email(sender, message, recipients)?;
    rmail_common::hold::hold(&app.mail_root, held, &email)?;
    Ok(())
}

/// Tell `sender` in their inbox who did not get the message.
fn tell(
    app: &App,
    sender: &User,
    message: &Message,
    recipients: &[(String, String)],
) -> anyhow::Result<()> {
    if rmail_common::resources::kind_of(&app.db_path, &sender.address)?.is_some() {
        anyhow::bail!("nobody reads the mail of a resource");
    }
    let (summary, details) = itip::summary_text(&message.calendar);
    let what = match message.method {
        Method::Request => "invitation",
        Method::Cancel => "cancellation",
        Method::Reply => "answer",
        Method::Counter => "proposal of another time",
        Method::DeclineCounter => "answer to the proposed time",
    };
    let list: String = recipients
        .iter()
        .map(|(address, reason)| format!("  {address}: {reason}\n"))
        .collect();
    let notice = rmail_common::compose::Outgoing {
        from: format!("postmaster@{}", sender.domain),
        to: vec![sender.address.clone()],
        subject: format!("Not delivered: {what} for \"{summary}\""),
        text: format!(
            "Your calendar has the change, but your {what} for \"{summary}\" did not reach:\n\n\
             {list}\nPlease tell them yourself.\n\n{details}\n"
        ),
        ..Default::default()
    };
    let notice = rmail_common::compose::build(&notice, false, None)?;
    rmail_common::imap_state::deliver_message(
        &app.mail_root,
        &sender.domain,
        &sender.localpart,
        &notice.bytes,
    )?;
    Ok(())
}

/// Whether a change tells the people the event involves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Notify {
    /// Invitations, updates, cancellations and replies go out.
    Send,
    /// The change is stored and nobody hears of it.
    Quiet,
}

/// What [`write`] stored, and whether that is the data exactly as the
/// caller's step gave it: scheduling may have added delivery statuses.
#[derive(Debug)]
pub(crate) struct Written {
    pub stored: Stored,
    pub as_given: bool,
}

/// Scheduling concerns the user's calendars: not address books, and not
/// the schedule inbox, which only the server fills.
fn schedules(collection: &Collection) -> bool {
    collection.kind == Kind::Calendar && !collection.inbox
}

/// Store the object `step` makes from the version it replaces, and send
/// the scheduling messages the change implies as `owner`, the calendar's
/// owner. `step` runs inside the write transaction, so its preconditions
/// and merges see exactly that version, and so does scheduling. Messages
/// go out once, and only when the change is stored; a refusal from `step`
/// or the store sends nothing.
pub(crate) fn write(
    app: &App,
    owner: &User,
    conn: &Connection,
    collection: &Collection,
    name: &str,
    notify: Notify,
    step: &mut dyn FnMut(Option<&Object>) -> Result<String, PutError>,
) -> anyhow::Result<Result<Written, PutError>> {
    let opened = Opened::new(owner, conn);
    write_in(app, owner, &opened, collection, name, notify, step)
}

/// [`write`] in the first of the databases `opened`, which is the owner's.
fn write_in(
    app: &App,
    owner: &User,
    opened: &Opened<'_>,
    collection: &Collection,
    name: &str,
    notify: Notify,
    step: &mut dyn FnMut(Option<&Object>) -> Result<String, PutError>,
) -> anyhow::Result<Result<Written, PutError>> {
    let conn = opened.conn;
    let mut outgoing = Vec::new();
    let mut as_given = true;
    let mut failed = None;
    let stored = store::put_with(conn, collection, name, &mut |current| {
        let data = step(current)?;
        if !schedules(collection) {
            return Ok(Prepared {
                data,
                schedule_tag: ScheduleTag::None,
            });
        }
        if notify == Notify::Quiet {
            return Ok(Prepared {
                data,
                schedule_tag: ScheduleTag::Keep,
            });
        }
        let (prepared, messages) =
            match prepare_put(app, owner, conn, (collection.id, name), current, &data) {
                Ok(planned) => planned,
                Err(error) => {
                    failed = Some(error);
                    return Err(PutError::PreconditionFailed);
                }
            };
        as_given = prepared.data == data;
        outgoing = messages;
        Ok(prepared)
    })?;
    if let Some(error) = failed {
        return Err(error);
    }
    Ok(stored.map(|stored| {
        deliver(app, outgoing, opened);
        Written { stored, as_given }
    }))
}

/// Delete an object and send what that implies as `owner`: cancellations
/// from the organizer, a decline from an attendee. Nothing goes out
/// unless the object was deleted, nor while a newer copy of the event is in
/// another of the owner's calendars.
pub(crate) fn delete(
    app: &App,
    owner: &User,
    conn: &Connection,
    collection: &Collection,
    name: &str,
    notify: Notify,
    precondition: Precondition<'_>,
) -> anyhow::Result<Deleted> {
    let sends = notify == Notify::Send && schedules(collection);
    // Looked up inside the write transaction, where the precondition runs:
    // of two deletions at once, one sees that it takes the last copy. And
    // nothing is deleted when it cannot be told who has to hear of it.
    let outgoing = std::cell::RefCell::new(Ok(Vec::new()));
    let deleted = store::delete(conn, collection, name, &|current| {
        if !precondition(current) {
            return false;
        }
        if sends && let Some(uid) = current.and_then(|object| object.uid.as_deref()) {
            *outgoing.borrow_mut() = store::copies(conn, uid)
                .and_then(|copies| prepare_delete(app, owner, &copies, (collection.id, name)));
        }
        outgoing.borrow().is_ok()
    })?;
    let outgoing = outgoing.into_inner()?;
    if matches!(deleted, Deleted::Deleted(_)) {
        deliver(app, outgoing, &Opened::new(owner, conn));
    }
    Ok(deleted)
}

/// Why [`transfer`] did not copy or move an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransferError {
    NotFound,
    /// The meeting would leave the calendars of the account it is scheduled
    /// for, whose guests could then never hear of a change.
    LeavesItsOwner,
    Refused(PutError),
}

/// One side of a [`transfer`]: a calendar or address book, whose it is, and
/// the object's name in it.
#[derive(Clone, Copy)]
pub(crate) struct Side<'a> {
    pub owner: &'a User,
    pub at: store::At<'a>,
}

/// Copy an object, or move it when `remove` is set; returns it as stored and
/// whether the destination was new. The people a meeting involves hear
/// nothing (RFC 6638 3.2.3.3, 3.2.3.4), unless it replaces a newer copy that
/// told them something else.
pub(crate) fn transfer(
    app: &App,
    from: Side<'_>,
    to: Side<'_>,
    remove: bool,
    precondition: &dyn Fn(&Object, Option<&Object>) -> bool,
) -> anyhow::Result<Result<(Object, bool), TransferError>> {
    let mut outgoing = Vec::new();
    let mut leaves = false;
    let same_owner = from.owner.address == to.owner.address;
    let done = store::transfer(from.at, to.at, remove, &mut |source, replaced| {
        if !precondition(source, replaced) {
            return Ok(false);
        }
        let Some(uid) = source
            .uid
            .as_deref()
            .filter(|_| schedules(to.at.collection))
        else {
            return Ok(true);
        };
        let place = (from.at.collection.id, from.at.name);
        if remove && !same_owner {
            let own = addresses(app, from.owner)?;
            let copies = store::copies(from.at.conn, uid)?;
            leaves = standing(&own, &copies, None).is_some()
                && standing(&own, &copies, Some(place)).is_none();
            if leaves {
                return Ok(false);
            }
        }
        if replaced.is_some() {
            let own = addresses(app, to.owner)?;
            let mut copies = store::copies(to.at.conn, uid)?;
            let before = standing(&own, &copies, None);
            let target = (to.at.collection.id, to.at.name);
            copies.retain(|(collection, object)| {
                let here = (collection.id, object.name.as_str());
                here != target && !(remove && same_owner && here == place)
            });
            copies.push((to.at.collection.clone(), source.clone()));
            copies.sort_by_key(|(_, object)| std::cmp::Reverse(object.modified));
            let after = standing(&own, &copies, None);
            if let Some(before) = before {
                let (messages, user, _) = messages_between(
                    &own,
                    Some(&before.calendar),
                    after.as_ref().map(|copy| &copy.calendar),
                );
                outgoing = plan(app, to.owner, user, &own, messages)?;
            }
        }
        Ok(true)
    })?;
    Ok(match done {
        store::Transferred::Done { object, created } => {
            let from = Opened::new(from.owner, from.at.conn);
            let to = Opened::new(to.owner, to.at.conn).within(Some(&from));
            deliver(app, outgoing, &to);
            Ok((*object, created))
        }
        store::Transferred::NotFound => Err(TransferError::NotFound),
        store::Transferred::Refused(_) if leaves => Err(TransferError::LeavesItsOwner),
        store::Transferred::Refused(error) => Err(TransferError::Refused(error)),
    })
}

fn uid_of(calendar: &text::Component) -> Option<String> {
    calendar
        .components
        .iter()
        .filter(|component| component.name != "VTIMEZONE")
        .find_map(|component| component.property("UID"))
        .map(|uid| uid.value.trim().to_string())
}

/// Put a message in `account`'s inbox and apply it to their copy of the
/// event (RFC 6638 4.1).
/// One lock per resource account, held from storing an invitation to
/// answering it, so two bookings arriving together are judged one after the
/// other (each would otherwise count the other, still unanswered, as busy).
fn resource_lock(address: &str) -> std::sync::Arc<std::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(address.to_ascii_lowercase())
        .or_default()
        .clone()
}

pub(super) fn deliver_local(
    app: &App,
    sender: &str,
    account: &User,
    message: &Message,
    opened: &Opened<'_>,
) -> anyhow::Result<()> {
    // A room or piece of equipment answers for itself.
    let resource = message.method == Method::Request
        && rmail_common::resources::kind_of(&app.db_path, &account.address)?.is_some();
    let recipient = addresses(app, account)?;
    let lock = resource.then(|| resource_lock(&account.address));
    let _held = lock
        .as_ref()
        .map(|lock| lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
    let new;
    let conn = match opened.of(account) {
        Some(conn) => conn,
        None => {
            new = open(app, account)?;
            &new
        }
    };
    let opened = Opened::new(account, conn).within(Some(opened));
    store::inbox_add(conn, &message.calendar.to_text())?;
    let Some(uid) = uid_of(&message.calendar) else {
        return Ok(());
    };
    // The lookup only picks where the copy is; the message is applied to
    // the version the write transaction holds, so concurrent replies or
    // the recipient's own edits are not lost.
    let (collection, name) = match store::find_by_uid(conn, &uid)? {
        Some((collection, object)) => (collection, object.name),
        None if message.method == Method::Request => (
            store::default_calendar(conn)?,
            format!("{}.ics", random_name()),
        ),
        None => return Ok(()),
    };
    let stored = store::put_with(conn, &collection, &name, &mut |current| {
        let copy = current.and_then(|object| text::parse(&object.data).ok());
        apply(message, copy.as_ref(), sender, &recipient).ok_or(store::PutError::PreconditionFailed)
    })?;
    match stored {
        Ok(stored) => {
            // The resource's copy before the change, to tell a new time
            // from an edit that leaves an approved booking as it was.
            let before = stored
                .previous
                .and_then(|object| text::parse(&object.data).ok());
            // The invitation is stored whatever becomes of the answer, but
            // without one the organizer has to hear that the booking failed.
            if resource {
                answer_as_resource(app, account, &opened, &collection, &name, before.as_ref())?;
            }
            Ok(())
        }
        // Nothing for this account to change.
        Err(store::PutError::PreconditionFailed) => Ok(()),
        Err(error) => anyhow::bail!("storing the event: {error:?}"),
    }
}

/// How far ahead a resource looks for clashes with a repeating booking.
const RESOURCE_HORIZON: i64 = 400 * 86_400;

/// A resource's answer to an invitation now in its calendar: accepted when
/// every occurrence (within [`RESOURCE_HORIZON`]) is free, declined when one
/// overlaps another booking. The reply goes out like anyone's. A resource
/// with an approver holds a booking that fits as tentative, and the
/// approver gets a booking request to answer in webmail.
fn answer_as_resource(
    app: &App,
    resource: &User,
    opened: &Opened<'_>,
    collection: &store::Collection,
    name: &str,
    before: Option<&text::Component>,
) -> anyhow::Result<()> {
    let Some(object) = store::object(opened.conn, collection, name)? else {
        return Ok(());
    };
    let calendar = text::parse(&object.data)?;
    let clash = clashes(app, resource, opened.conn, &calendar)?;
    let approver = if clash {
        None
    } else {
        rmail_common::resources::approver_of(&app.db_path, &resource.address)?
    };
    // An approved booking stays approved through edits that keep its times.
    let own = addresses(app, resource)?;
    let kept = before.is_some_and(|before| {
        own_answer(before, &own).as_deref() == Some("ACCEPTED") && times(before) == times(&calendar)
    });
    let partstat = match (clash, &approver) {
        (true, _) => "DECLINED",
        (false, Some(_)) if !kept => "TENTATIVE",
        (false, _) => "ACCEPTED",
    };
    if set_resource_answer(app, resource, opened, collection, name, partstat)?
        && partstat == "TENTATIVE"
        && let Some(approver) = approver
    {
        request_approval(app, resource, &approver, &calendar)?;
    }
    Ok(())
}

/// Whether an occurrence (within [`RESOURCE_HORIZON`]) overlaps another
/// of the resource's bookings.
fn clashes(
    app: &App,
    resource: &User,
    conn: &Connection,
    calendar: &text::Component,
) -> anyhow::Result<bool> {
    let now = chrono::Utc::now().timestamp();
    let (from, until) = (now - 86_400, now + RESOURCE_HORIZON);
    let wanted = recur::occurrences(calendar, from, until);
    let taken = busy(
        app,
        resource,
        conn,
        from,
        until,
        Counted::BesidesBooking(uid_of(calendar).as_deref()),
    )?;
    Ok(wanted.iter().any(|occurrence| {
        taken
            .iter()
            .any(|(begin, finish, _)| occurrence.start < *finish && *begin < occurrence.end)
    }))
}

/// When an event happens (within [`RESOURCE_HORIZON`]).
fn times(calendar: &text::Component) -> Vec<(i64, i64)> {
    let now = chrono::Utc::now().timestamp();
    recur::occurrences(calendar, now - 86_400, now + RESOURCE_HORIZON)
        .iter()
        .map(|occurrence| (occurrence.start, occurrence.end))
        .collect()
}

/// The PARTSTAT of whichever of `own` the event invites.
fn own_answer(calendar: &text::Component, own: &[String]) -> Option<String> {
    calendar
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .flat_map(|c| c.properties_named("ATTENDEE"))
        .find(|attendee| {
            itip::address(&attendee.value)
                .is_some_and(|found| own.iter().any(|o| o.eq_ignore_ascii_case(&found)))
        })
        .map(|attendee| {
            attendee
                .param("PARTSTAT")
                .unwrap_or("NEEDS-ACTION")
                .to_ascii_uppercase()
        })
}

/// Set the resource's own PARTSTAT on the event `name` and send the reply;
/// false when the event is gone or does not invite the resource.
fn set_resource_answer(
    app: &App,
    resource: &User,
    opened: &Opened<'_>,
    collection: &store::Collection,
    name: &str,
    partstat: &str,
) -> anyhow::Result<bool> {
    let own = addresses(app, resource)?;
    let mut invited = false;
    let written = write_in(
        app,
        resource,
        opened,
        collection,
        name,
        Notify::Send,
        &mut |current| {
            let Some(mut copy) = current.and_then(|object| text::parse(&object.data).ok()) else {
                return Err(PutError::PreconditionFailed);
            };
            let Some(me) = own
                .iter()
                .find(|address| itip::role(&copy, address) == Role::Attendee)
                .cloned()
            else {
                return Err(PutError::PreconditionFailed);
            };
            invited = true;
            for component in copy.components.iter_mut().filter(|c| c.name != "VTIMEZONE") {
                for attendee in component
                    .properties
                    .iter_mut()
                    .filter(|property| property.name == "ATTENDEE")
                {
                    if itip::address(&attendee.value)
                        .is_some_and(|found| found.eq_ignore_ascii_case(&me))
                    {
                        attendee.set_param("PARTSTAT", Some(partstat));
                        attendee.set_param("RSVP", None);
                    }
                }
            }
            Ok(copy.to_text())
        },
    )?;
    if invited && written.is_ok() {
        webmail_log!("info", "resource_answered", { "resource": resource.address, "answer": partstat });
        return Ok(true);
    }
    Ok(false)
}

/// The header a booking request carries: `<resource> <event UID>`.
pub(crate) const BOOKING_HEADER: &str = "X-Rmail-Booking";

/// Ask a resource's approver about a booking held as tentative: a message
/// in their inbox that webmail shows with Approve and Decline.
fn request_approval(
    app: &crate::api::AppState,
    resource: &User,
    approver: &str,
    calendar: &text::Component,
) -> anyhow::Result<()> {
    let Some(uid) = uid_of(calendar) else {
        return Ok(());
    };
    let Some((local, domain)) = approver.split_once('@') else {
        return Ok(());
    };
    let summary = crate::api::events::fields_of(calendar, None)
        .map(|fields| fields.summary.replace(['\r', '\n'], " "))
        .unwrap_or_default();
    let organizer = itip::organizer(calendar).unwrap_or_default();
    let when = recur::occurrences(calendar, i64::MIN / 4, i64::MAX / 4)
        .first()
        .map(|o| {
            chrono::DateTime::from_timestamp(o.start, 0)
                .unwrap_or_default()
                .format("%A %e %B %Y, %H:%M UTC")
                .to_string()
        })
        .unwrap_or_default();
    let message = format!(
        "From: {resource}\r\nTo: {approver}\r\nSubject: Booking request: {subject}\r\nDate: {date}\r\n\
         Message-ID: <booking-{random}@{domain}>\r\n{BOOKING_HEADER}: {resource} {uid}\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         {organizer} would like to book {resource}{for_what}{at}.\r\n\r\n\
         It fits the calendar and is held as tentative until you approve or decline it in webmail.\r\n",
        resource = resource.address,
        subject = if summary.is_empty() {
            resource.address.clone()
        } else {
            format!("{summary} ({})", resource.address)
        },
        date = chrono::Utc::now().to_rfc2822(),
        random = random_name(),
        for_what = if summary.is_empty() {
            String::new()
        } else {
            format!(" for \"{summary}\"")
        },
        at = if when.is_empty() {
            String::new()
        } else {
            format!(", starting {when}")
        },
    );
    rmail_common::imap_state::deliver_message(&app.mail_root, domain, local, message.as_bytes())?;
    webmail_log!("info", "resource_approval_requested", { "resource": resource.address, "approver": approver });
    Ok(())
}

/// What became of an approver's answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BookingAnswer {
    Answered,
    /// The booking is gone, or no longer invites the resource.
    Gone,
    /// Approving would double-book the resource.
    Clash,
}

/// The approver's answer to a booking held for approval: the resource's
/// reply goes to the organizer. An approval is checked for clashes again,
/// under the resource's lock, since other bookings may have come since.
pub(crate) fn answer_booking(
    app: &std::sync::Arc<crate::api::AppState>,
    resource: &User,
    uid: &str,
    approve: bool,
) -> anyhow::Result<BookingAnswer> {
    let lock = resource_lock(&resource.address);
    let _held = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let conn = open(app, resource)?;
    let Some((collection, object)) = store::find_by_uid(&conn, uid)? else {
        return Ok(BookingAnswer::Gone);
    };
    if approve && clashes(app, resource, &conn, &text::parse(&object.data)?)? {
        return Ok(BookingAnswer::Clash);
    }
    let answered = set_resource_answer(
        app,
        resource,
        &Opened::new(resource, &conn),
        &collection,
        &object.name,
        if approve { "ACCEPTED" } else { "DECLINED" },
    )?;
    Ok(if answered {
        BookingAnswer::Answered
    } else {
        BookingAnswer::Gone
    })
}

/// The recipient's copy after a message from `sender`, or `None` when the
/// message does not change it: only the event's organizer changes an
/// existing copy, and a reply only reaches the organizer's own copy.
fn apply(
    message: &Message,
    copy: Option<&text::Component>,
    sender: &str,
    recipient: &[String],
) -> Option<Prepared> {
    let organized_by_sender = |copy: &text::Component| {
        itip::organizer(copy).is_some_and(|organizer| organizer.eq_ignore_ascii_case(sender))
    };
    let (calendar, schedule_tag) = match (message.method, copy) {
        (Method::Request, None) => (
            itip::apply_request(None, &message.calendar),
            ScheduleTag::New,
        ),
        (Method::Request, Some(copy)) if organized_by_sender(copy) => (
            itip::apply_request(Some(copy), &message.calendar),
            ScheduleTag::New,
        ),
        (Method::Cancel, Some(copy)) if organized_by_sender(copy) => (
            itip::apply_cancel(copy, &message.calendar),
            ScheduleTag::New,
        ),
        (Method::Reply, Some(copy))
            if recipient
                .iter()
                .any(|address| itip::role(copy, address) == Role::Organizer) =>
        {
            (
                itip::apply_reply(copy, &message.calendar, sender)?,
                ScheduleTag::Keep,
            )
        }
        _ => return None,
    };
    Some(Prepared {
        data: calendar.to_text(),
        schedule_tag,
    })
}

pub(crate) fn random_name() -> String {
    (0..16)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect()
}

/// An iMIP email (RFC 6047) with the message as a `text/calendar` part.
fn email(sender: &str, message: &Message, recipients: &[String]) -> anyhow::Result<Vec<u8>> {
    let (summary, details) = itip::summary_text(&message.calendar);
    let (subject, intro) = match message.method {
        Method::Request => (
            format!("Invitation: {summary}"),
            format!("{sender} invites you to \"{summary}\"."),
        ),
        Method::Cancel => (
            format!("Cancelled: {summary}"),
            format!("{sender} cancelled \"{summary}\"."),
        ),
        Method::Counter => (
            format!("New time proposed: {summary}"),
            format!("{sender} proposes another time for \"{summary}\"."),
        ),
        Method::DeclineCounter => (
            format!("Proposal declined: {summary}"),
            format!("{sender} keeps the time of \"{summary}\"."),
        ),
        Method::Reply => {
            let answer = message
                .calendar
                .components
                .iter()
                .flat_map(|component| component.properties_named("ATTENDEE"))
                .find_map(|attendee| attendee.param("PARTSTAT"))
                .unwrap_or("NEEDS-ACTION")
                .to_ascii_uppercase();
            let (word, verb) = match answer.as_str() {
                "ACCEPTED" => ("Accepted", "accepted"),
                "DECLINED" => ("Declined", "declined"),
                "TENTATIVE" => ("Tentative", "tentatively accepted"),
                _ => ("Reply", "replied to"),
            };
            (
                format!("{word}: {summary}"),
                format!("{sender} {verb} \"{summary}\"."),
            )
        }
    };
    let outgoing = rmail_common::compose::Outgoing {
        from: sender.to_string(),
        to: recipients.to_vec(),
        cc: Vec::new(),
        bcc: Vec::new(),
        subject,
        text: format!("{intro}\n\n{details}\n"),
        in_reply_to: None,
        references: None,
        attachments: Vec::new(),
        calendar: Some(rmail_common::compose::CalendarPart {
            method: message.method.as_str().to_string(),
            data: message.calendar.to_text(),
        }),
        ..Default::default()
    };
    Ok(rmail_common::compose::build(&outgoing, false, None)?.bytes)
}

/// Mail the message to `recipients`; returns those the server refused.
fn send_email(
    app: &App,
    account: &User,
    sender: &str,
    message: &Message,
    recipients: &[String],
) -> anyhow::Result<Vec<RefusedRecipient>> {
    let Some(submission) = app.submission else {
        anyhow::bail!("sending is off");
    };
    let email = email(sender, message, recipients)?;
    // One attendee whose address is wrong does not keep the others from
    // hearing about the event.
    let refused = tokio::runtime::Handle::current().block_on(async {
        let mut offer = crate::submit::offer(
            submission,
            &app.mail_root,
            &account.address,
            sender,
            recipients,
            &email,
        )
        .await?;
        let refused = std::mem::take(&mut offer.refused);
        offer.hand_over().await.map(|()| refused)
    })?;
    if !refused.is_empty() {
        webmail_log!("warn", "scheduling_recipients_refused", {
            "sender": sender,
            "refused": refused.iter().map(ToString::to_string).collect::<Vec<_>>()
        });
    }
    Ok(refused)
}

// ---------------------------------------------------------------------------
// Free-busy (RFC 6638 5)

/// POST to the outbox: a `VFREEBUSY` request for some attendees.
pub(crate) fn post(
    dav: &Dav,
    target: Target,
    headers: &HeaderMap,
    body: &[u8],
) -> anyhow::Result<Response> {
    let app = &dav.app;
    if !matches!(target, Target::Outbox) {
        return Ok(status(StatusCode::METHOD_NOT_ALLOWED));
    }
    let is_calendar = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .trim()
                .to_ascii_lowercase()
                .starts_with("text/calendar")
        });
    let invalid = || {
        xml_response(
            StatusCode::BAD_REQUEST,
            xml::error("<c:valid-calendar-data/>"),
        )
    };
    if !is_calendar || body.len() > super::MAX_RESOURCE_SIZE {
        return Ok(invalid());
    }
    let Some(request) = std::str::from_utf8(body)
        .ok()
        .and_then(|data| text::parse(data).ok())
    else {
        return Ok(invalid());
    };
    let method = request
        .property("METHOD")
        .and_then(|m| Method::parse(&m.value));
    let Some(query) = request
        .components
        .iter()
        .find(|component| component.name == "VFREEBUSY")
        .filter(|_| method == Some(Method::Request))
    else {
        // Only free-busy queries are posted; events are scheduled by PUT.
        return Ok(xml_response(
            StatusCode::FORBIDDEN,
            xml::error("<c:valid-scheduling-message/>"),
        ));
    };
    let organizer = query.property("ORGANIZER");
    let own = addresses(app, &dav.user)?;
    if organizer
        .and_then(|organizer| itip::address(&organizer.value))
        .is_none_or(|address| !own.iter().any(|own| own.eq_ignore_ascii_case(&address)))
    {
        return Ok(xml_response(
            StatusCode::FORBIDDEN,
            xml::error("<c:organizer-allowed/>"),
        ));
    }
    let (Some(start), Some(end)) = (
        query.property("DTSTART").and_then(recur::instant),
        query.property("DTEND").and_then(recur::instant),
    ) else {
        return Ok(invalid());
    };
    if end <= start || end - start > MAX_FREEBUSY_RANGE {
        return Ok(invalid());
    }
    let mut responses = String::new();
    for attendee in query.properties_named("ATTENDEE").take(MAX_RECIPIENTS) {
        let (status, data) = match itip::address(&attendee.value) {
            None => ("3.7;Invalid calendar user", None),
            Some(address) => match freebusy_account(dav, &dav.user, &address)? {
                Some(account) => (
                    "2.0;Success",
                    Some(freebusy_reply(dav, &account, query, attendee, start, end)?),
                ),
                None => ("5.3;No scheduling support for user", None),
            },
        };
        responses.push_str(&format!(
            "<c:response><c:recipient>{}</c:recipient><c:request-status>{status}</c:request-status>{}</c:response>",
            xml::href(&attendee.value),
            data.map(|data| format!("<c:calendar-data>{}</c:calendar-data>", xml::escape(&data)))
                .unwrap_or_default()
        ));
    }
    Ok(xml_response(
        StatusCode::OK,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<c:schedule-response {ROOT_NAMESPACES}>{responses}</c:schedule-response>"
        ),
    ))
}

/// Which of an account's events make it busy.
#[derive(Clone, Copy)]
enum Counted<'a> {
    /// What others are told: not the calendars the account left out of its
    /// free-busy times (RFC 6638 9.1).
    Shown,
    /// A room's other bookings, in any of its calendars: leaving a calendar
    /// out must not let two bookings share the room. The one with this UID
    /// is the one being answered.
    BesidesBooking(Option<&'a str>),
}

/// Busy periods of `account`, whose database `conn` is, between `start` and `end`: opaque, not
/// cancelled, not declined events; tentative ones apart.
fn busy(
    app: &App,
    account: &User,
    conn: &Connection,
    start: i64,
    end: i64,
    counted: Counted<'_>,
) -> anyhow::Result<Vec<(i64, i64, bool)>> {
    let own = addresses(app, account)?;
    let mut periods = Vec::new();
    let skip = match counted {
        Counted::Shown => None,
        Counted::BesidesBooking(uid) => uid,
    };
    for collection in store::collections(conn, store::Kind::Calendar)? {
        if collection.transparent && matches!(counted, Counted::Shown) {
            continue;
        }
        for object in store::objects(conn, &collection)? {
            if object.component.as_deref() != Some("VEVENT")
                || object.start.is_some_and(|begin| begin >= end)
                || object.end.is_some_and(|finish| finish <= start)
            {
                continue;
            }
            if skip.is_some() && object.uid.as_deref() == skip {
                continue;
            }
            let Ok(calendar) = text::parse(&object.data) else {
                continue;
            };
            for occurrence in recur::occurrences(&calendar, start, end) {
                let event = &calendar.components[occurrence.component];
                let value = |name: &str| {
                    event
                        .property(name)
                        .map(|property| property.value.trim().to_ascii_uppercase())
                };
                let declined = event
                    .properties_named("ATTENDEE")
                    .filter(|attendee| {
                        itip::address(&attendee.value).is_some_and(|address| {
                            own.iter().any(|own| own.eq_ignore_ascii_case(&address))
                        })
                    })
                    .any(|attendee| {
                        attendee
                            .param("PARTSTAT")
                            .is_some_and(|partstat| partstat.eq_ignore_ascii_case("DECLINED"))
                    });
                if value("TRANSP").as_deref() == Some("TRANSPARENT")
                    || value("STATUS").as_deref() == Some("CANCELLED")
                    || declined
                    || occurrence.end <= occurrence.start
                {
                    continue;
                }
                let tentative = value("STATUS").as_deref() == Some("TENTATIVE");
                periods.push((
                    occurrence.start.max(start),
                    occurrence.end.min(end),
                    tentative,
                ));
            }
        }
    }
    Ok(merge(periods))
}

/// Overlapping periods of the same kind joined, sorted by start.
fn merge(mut periods: Vec<(i64, i64, bool)>) -> Vec<(i64, i64, bool)> {
    periods.sort();
    let mut merged: Vec<(i64, i64, bool)> = Vec::new();
    for tentative in [false, true] {
        let mut last: Option<(i64, i64)> = None;
        for &(begin, finish, _) in periods.iter().filter(|p| p.2 == tentative) {
            match &mut last {
                Some((_, until)) if begin <= *until => *until = (*until).max(finish),
                _ => {
                    if let Some((a, b)) = last.take() {
                        merged.push((a, b, tentative));
                    }
                    last = Some((begin, finish));
                }
            }
        }
        if let Some((a, b)) = last {
            merged.push((a, b, tentative));
        }
    }
    merged.sort();
    merged
}

fn freebusy_reply(
    dav: &Dav,
    account: &User,
    query: &text::Component,
    attendee: &text::Property,
    start: i64,
    end: i64,
) -> anyhow::Result<String> {
    let mut reply = text::Component::new("VFREEBUSY");
    if let Some(uid) = query.property("UID") {
        reply.properties.push(uid.clone());
    }
    reply.set_property("DTSTAMP", &recur::utc_text(chrono::Utc::now().timestamp()));
    reply.set_property("DTSTART", &recur::utc_text(start));
    reply.set_property("DTEND", &recur::utc_text(end));
    if let Some(organizer) = query.property("ORGANIZER") {
        reply.properties.push(organizer.clone());
    }
    reply.properties.push(attendee.clone());
    let other;
    let conn = if account.address == dav.user.address {
        &dav.conn
    } else {
        other = open(&dav.app, account)?;
        &other
    };
    for (begin, finish, tentative) in busy(&dav.app, account, conn, start, end, Counted::Shown)? {
        let mut line = text::Property::new(
            "FREEBUSY",
            &format!("{}/{}", recur::utc_text(begin), recur::utc_text(finish)),
        );
        line.set_param(
            "FBTYPE",
            Some(if tentative { "BUSY-TENTATIVE" } else { "BUSY" }),
        );
        reply.properties.push(line);
    }
    let mut calendar = text::Component::new("VCALENDAR");
    calendar.set_property("VERSION", "2.0");
    calendar.set_property("PRODID", "-//rMail//CalDAV//EN");
    calendar.set_property("METHOD", "REPLY");
    calendar.components.push(reply);
    Ok(calendar.to_text())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dav::tests::{USER, meeting, state, state_with};

    const GUEST: &str = "other@example.test";

    fn account(address: &str) -> User {
        let (localpart, domain) = address.rsplit_once('@').unwrap();
        User {
            address: address.to_string(),
            domain: domain.to_string(),
            localpart: localpart.to_string(),
        }
    }

    fn open(app: &App, address: &str) -> rmail_common::sqlite_pool::SqliteConnection {
        let user = account(address);
        rmail_common::jmap::store::open(&app.mail_root, &user.domain, &user.localpart).unwrap()
    }

    /// The guest's copy of the meeting and how many messages its schedule
    /// inbox holds.
    fn heard(app: &App) -> (Option<String>, usize) {
        let conn = open(app, GUEST);
        let copy = store::find_by_uid(&conn, "meet-1")
            .unwrap()
            .map(|(_, object)| object.data);
        let inbox = store::inbox(&conn).unwrap();
        (copy, store::objects(&conn, &inbox).unwrap().len())
    }

    fn invitation() -> String {
        meeting(&[(GUEST, "NEEDS-ACTION")], "Review", "")
    }

    /// Store the invitation in the organizer's default calendar as `name`.
    fn invite(app: &App, name: &str, notify: Notify) -> Result<Written, PutError> {
        let conn = open(app, USER);
        let calendar = store::default_calendar(&conn).unwrap();
        write(
            app,
            &account(USER),
            &conn,
            &calendar,
            name,
            notify,
            &mut |_| Ok(invitation()),
        )
        .unwrap()
    }

    #[test]
    fn a_stored_change_reaches_the_guest_once() {
        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        let written = invite(&app, "meet.ics", Notify::Send).unwrap();
        // The organizer's copy says how the invitation went out.
        assert!(!written.as_given);
        assert!(written.stored.created);
        assert!(written.stored.schedule_tag.is_some());
        let conn = open(&app, USER);
        let calendar = store::default_calendar(&conn).unwrap();
        let stored = store::object(&conn, &calendar, "meet.ics")
            .unwrap()
            .unwrap();
        assert!(stored.data.contains("SCHEDULE-STATUS=1.2"));
        let (copy, messages) = heard(&app);
        assert!(copy.is_some_and(|copy| copy.contains("SUMMARY:Review")));
        assert_eq!(messages, 1);
    }

    #[test]
    fn a_change_that_is_not_stored_reaches_nobody() {
        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        let conn = open(&app, USER);
        let calendar = store::default_calendar(&conn).unwrap();
        let organizer = account(USER);
        // The caller's step refuses.
        let refused = write(
            &app,
            &organizer,
            &conn,
            &calendar,
            "meet.ics",
            Notify::Send,
            &mut |_| Err(PutError::PreconditionFailed),
        )
        .unwrap();
        assert_eq!(refused.unwrap_err(), PutError::PreconditionFailed);
        // The store refuses what the step made.
        let invalid = write(
            &app,
            &organizer,
            &conn,
            &calendar,
            "meet.ics",
            Notify::Send,
            &mut |_| Ok("not a calendar".to_string()),
        )
        .unwrap();
        assert!(matches!(invalid, Err(PutError::InvalidData(_))));
        // The store refuses after scheduling has prepared the invitation:
        // the UID is already taken by another object.
        invite(&app, "first.ics", Notify::Quiet).unwrap();
        let conflict = invite(&app, "second.ics", Notify::Send);
        assert_eq!(
            conflict.unwrap_err(),
            PutError::UidConflict("first.ics".to_string())
        );
        assert_eq!(heard(&app), (None, 0));
    }

    #[test]
    fn a_quiet_change_is_stored_as_given_and_reaches_nobody() {
        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        let written = invite(&app, "meet.ics", Notify::Quiet).unwrap();
        assert!(written.as_given);
        assert_eq!(written.stored.schedule_tag, None);
        assert_eq!(heard(&app), (None, 0));
    }

    #[test]
    fn the_schedule_inbox_never_schedules() {
        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        let conn = open(&app, USER);
        let inbox = store::inbox(&conn).unwrap();
        let written = write(
            &app,
            &account(USER),
            &conn,
            &inbox,
            "meet.ics",
            Notify::Send,
            &mut |_| Ok(invitation()),
        )
        .unwrap()
        .unwrap();
        assert!(written.as_given);
        assert_eq!(written.stored.schedule_tag, None);
        assert_eq!(heard(&app), (None, 0));
        let deleted = delete(
            &app,
            &account(USER),
            &conn,
            &inbox,
            "meet.ics",
            Notify::Send,
            &|_| true,
        )
        .unwrap();
        assert!(matches!(deleted, Deleted::Deleted(_)));
        assert_eq!(heard(&app), (None, 0));
    }

    #[test]
    fn deleting_cancels_only_when_deleted_and_not_quiet() {
        let cancelled = |app: &App| {
            heard(app)
                .0
                .is_some_and(|copy| copy.contains("STATUS:CANCELLED"))
        };
        let remove = |app: &App, notify, precondition: Precondition<'_>| {
            let conn = open(app, USER);
            let calendar = store::default_calendar(&conn).unwrap();
            delete(
                app,
                &account(USER),
                &conn,
                &calendar,
                "meet.ics",
                notify,
                precondition,
            )
            .unwrap()
        };

        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        invite(&app, "meet.ics", Notify::Send).unwrap();
        // A refused delete tells nobody.
        let refused = remove(&app, Notify::Send, &|_| false);
        assert!(matches!(refused, Deleted::PreconditionFailed));
        assert!(!cancelled(&app));
        assert_eq!(heard(&app).1, 1);
        // A delete cancels, once.
        assert!(matches!(
            remove(&app, Notify::Send, &|_| true),
            Deleted::Deleted(_)
        ));
        assert!(cancelled(&app));
        assert_eq!(heard(&app).1, 2);
        assert!(matches!(
            remove(&app, Notify::Send, &|_| true),
            Deleted::NotFound
        ));
        assert_eq!(heard(&app).1, 2);

        // A quiet delete leaves the guest's copy as it was.
        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        invite(&app, "meet.ics", Notify::Send).unwrap();
        assert!(matches!(
            remove(&app, Notify::Quiet, &|_| true),
            Deleted::Deleted(_)
        ));
        assert!(!cancelled(&app));
        assert_eq!(heard(&app).1, 1);
    }

    #[test]
    fn a_client_that_raises_the_sequence_for_an_alarm_tells_nobody() {
        let td = tempfile::tempdir().unwrap();
        let app = state(&td);
        let conn = open(&app, USER);
        let calendar = store::default_calendar(&conn).unwrap();
        let put = |summary: &str, extra: &str| {
            let data = meeting(&[(GUEST, "NEEDS-ACTION")], summary, extra);
            write(
                &app,
                &account(USER),
                &conn,
                &calendar,
                "meet.ics",
                Notify::Send,
                &mut |_| Ok(data.clone()),
            )
            .unwrap()
            .unwrap();
            store::object(&conn, &calendar, "meet.ics")
                .unwrap()
                .unwrap()
                .data
        };
        put("Review", "SEQUENCE:1\r\n");
        assert_eq!(heard(&app).1, 1);
        let alarm =
            "SEQUENCE:2\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n";
        let stored = put("Review", alarm);
        assert!(
            stored.contains("VALARM") && stored.contains("SEQUENCE:1"),
            "an answer to the first version still counts: {stored}"
        );
        assert_eq!(heard(&app).1, 1);
        let stored = put("Review again", "SEQUENCE:2\r\n");
        assert!(stored.contains("SEQUENCE:2"));
        assert_eq!(heard(&app).1, 2);
    }

    /// Not a room of other tests: bookings of one address wait for each other,
    /// here for as long as its calendar is locked.
    const ROOM: &str = "hall@example.test";

    /// Nobody else can write to this account's calendars.
    fn lock(app: &App, address: &str) -> Connection {
        let user = account(address);
        let path =
            rmail_common::imap_state::state_db_path(&app.mail_root, &user.domain, &user.localpart);
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn
    }

    fn room(app: &App) {
        rmail_common::db::add_mailbox(&app.db_path, ROOM, Some("plain:x"), None, None).unwrap();
        let kind = Some(rmail_common::resources::ResourceKind::Room);
        rmail_common::resources::set(&app.db_path, ROOM, kind).unwrap();
    }

    fn invite_all(app: &App, guests: &[&str]) {
        let guests: Vec<_> = guests
            .iter()
            .map(|guest| (*guest, "NEEDS-ACTION"))
            .collect();
        let conn = open(app, USER);
        let calendar = store::default_calendar(&conn).unwrap();
        let written = write(
            app,
            &account(USER),
            &conn,
            &calendar,
            "meet.ics",
            Notify::Send,
            &mut |_| Ok(meeting(&guests, "Review", "")),
        );
        written.unwrap().unwrap();
    }

    /// The messages in the organizer's inbox.
    fn told(app: &App) -> Vec<String> {
        let folder = app.mail_root.join("example.test/user/Maildir");
        ["new", "cur"]
            .iter()
            .filter_map(|part| std::fs::read_dir(folder.join(part)).ok())
            .flatten()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect()
    }

    fn kept(app: &App) -> Vec<rmail_common::hold::Held> {
        rmail_common::hold::waiting_for(&app.mail_root, USER).unwrap()
    }

    /// A submission server that answers each recipient as `reply` says, for
    /// one message.
    fn submission(reply: fn(&str) -> &'static str) -> std::net::SocketAddr {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let lines = BufReader::new(stream.try_clone().unwrap()).lines();
            stream.write_all(b"220 test\r\n").unwrap();
            let mut in_data = false;
            for line in lines.map_while(Result::ok) {
                let answer = match line.split([' ', ':']).next().unwrap_or_default() {
                    "." => {
                        in_data = false;
                        "250 queued"
                    }
                    _ if in_data => continue,
                    "AUTH" => "235 ok",
                    "RCPT" => reply(&line),
                    "DATA" => {
                        in_data = true;
                        "354 go on"
                    }
                    "QUIT" => "221 bye",
                    _ => "250 ok",
                };
                let _ = stream.write_all(format!("{answer}\r\n").as_bytes());
            }
        });
        address
    }

    /// Nothing listens there, as while the server restarts.
    fn nobody() -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    #[test]
    fn an_invitation_to_a_busy_mailbox_is_mailed_later() {
        let td = tempfile::tempdir().unwrap();
        let app = state_with(&td, Some(nobody()));
        drop(open(&app, GUEST));
        let busy = lock(&app, GUEST);
        invite_all(&app, &[GUEST, "third@example.test"]);
        drop(busy);
        let kept = kept(&app);
        assert_eq!(kept.len(), 1);
        // Only the one who does not have it, from the organizer.
        assert_eq!(kept[0].recipients, [GUEST]);
        assert_eq!(kept[0].mail_from, USER);
        assert!(kept[0].release_at <= chrono::Utc::now().timestamp());
        let message = rmail_common::hold::message(&app.mail_root, &kept[0].id).unwrap();
        let message = String::from_utf8(message.unwrap()).unwrap();
        assert!(message.contains("method=REQUEST"), "{message}");
        assert!(told(&app).is_empty());
        let conn = open(&app, "third@example.test");
        assert!(store::find_by_uid(&conn, "meet-1").unwrap().is_some());
    }

    #[test]
    fn the_organizer_hears_of_an_invitation_that_cannot_be_kept() {
        let td = tempfile::tempdir().unwrap();
        // Sending is off.
        let app = state(&td);
        drop(open(&app, GUEST));
        let busy = lock(&app, GUEST);
        invite_all(&app, &[GUEST]);
        drop(busy);
        assert!(kept(&app).is_empty());
        let told = told(&app);
        assert_eq!(told.len(), 1);
        assert!(told[0].contains("Not delivered: invitation"), "{told:?}");
        assert!(told[0].contains(GUEST), "{told:?}");
    }

    #[test]
    fn the_organizer_hears_of_a_room_that_was_busy() {
        let td = tempfile::tempdir().unwrap();
        let app = state_with(&td, Some(nobody()));
        room(&app);
        drop(open(&app, ROOM));
        let busy = lock(&app, ROOM);
        invite_all(&app, &[ROOM, GUEST]);
        drop(busy);
        // By mail a room would never answer.
        assert!(kept(&app).is_empty());
        let told = told(&app);
        assert_eq!(told.len(), 1);
        assert!(told[0].contains(ROOM), "{told:?}");
        assert!(!told[0].contains(GUEST), "{told:?}");
        assert_eq!(heard(&app).1, 1);
    }

    /// Whether the invited account is a room is not known: it is not taken
    /// for a person, whose event would then wait for an answer.
    #[test]
    fn the_organizer_hears_when_it_is_not_known_who_was_invited() {
        let td = tempfile::tempdir().unwrap();
        let app = state_with(&td, Some(nobody()));
        room(&app);
        let conn = Connection::open(&app.db_path).unwrap();
        conn.execute_batch("ALTER TABLE resources RENAME COLUMN kind TO away")
            .unwrap();
        let (organizer, calendar) = (account(USER), itip_request(ROOM));
        let conn = open(&app, USER);
        let opened = Opened::new(&organizer, &conn);
        let room = account(ROOM);
        assert!(deliver_local(&app, USER, &room, &calendar, &opened).is_err());
        let mut undelivered = Undelivered::default();
        undelivered.here(&app, ROOM, &room);
        assert!(undelivered.later.is_empty());
        assert_eq!(undelivered.never.len(), 1);
    }

    fn itip_request(guest: &str) -> Message {
        Message {
            method: Method::Request,
            recipients: vec![guest.to_string()],
            calendar: text::parse(&meeting(&[(guest, "NEEDS-ACTION")], "Review", "")).unwrap(),
        }
    }

    #[test]
    fn refused_recipients_are_kept_or_told() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _runtime = runtime.enter();
        let td = tempfile::tempdir().unwrap();
        let app = state_with(
            &td,
            Some(submission(|line| {
                if line.contains("gone@") {
                    "550 5.1.1 nobody here"
                } else if line.contains("full@") {
                    "452 4.2.2 full"
                } else {
                    "250 ok"
                }
            })),
        );
        let guests = ["fine@out.test", "gone@out.test", "full@out.test"];
        invite_all(&app, &guests);
        let kept = kept(&app);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].recipients, ["full@out.test"]);
        let told = told(&app);
        assert_eq!(told.len(), 1);
        assert!(told[0].contains("gone@out.test: 550"), "{told:?}");
        assert!(!told[0].contains("full@out.test"), "{told:?}");
    }

    #[test]
    fn an_invitation_waits_while_the_server_is_down() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _runtime = runtime.enter();
        let td = tempfile::tempdir().unwrap();
        let app = state_with(&td, Some(nobody()));
        invite_all(&app, &["one@out.test", "two@out.test"]);
        let kept = kept(&app);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].recipients, ["one@out.test", "two@out.test"]);
        assert!(told(&app).is_empty());
    }
}
