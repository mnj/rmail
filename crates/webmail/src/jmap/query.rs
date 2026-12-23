//! `/query` support: filters, paging (RFC 8620 section 5.5) and
//! Email/query (RFC 8621 section 4.4).
//!
//! Query results are computed from scratch each time, so `/queryChanges`
//! answers `cannotCalculateChanges` and clients run the query again.
//!
//! A mail app shows one page of a mailbox, newest first. For that the emails
//! are read in the order of the result and only until the page is full (see
//! [`stops_early`]). Everything else looks at all the emails the filter may
//! match. Both decide with the same [`Filter`], so they agree.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use rmail_common::jmap::mime;
use rmail_common::jmap::store::{self, Candidate, ReceivedOrder, Scan};
use rmail_common::sqlite_pool::SqliteConnection;
use serde_json::{Map, Value, json};

use super::{Account, Ctx, MethodError, MethodResult, keyword_to_flag, parse_utc_date};

pub(crate) const EMAIL_SORT_OPTIONS: &[&str] = &[
    "receivedAt",
    "sentAt",
    "size",
    "from",
    "to",
    "subject",
    "hasKeyword",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
];

/// Decides whether one `FilterCondition` matches.
pub(crate) type Condition<'a> = dyn Fn(&Map<String, Value>) -> Result<bool, MethodError> + 'a;

/// Evaluate a `FilterOperator`/`FilterCondition` tree.
pub(crate) fn matches(filter: &Value, condition: &Condition) -> Result<bool, MethodError> {
    let object = filter
        .as_object()
        .ok_or_else(|| MethodError::invalid("a filter must be an object"))?;
    let Some(operator) = object.get("operator") else {
        return condition(object);
    };
    let conditions = object
        .get("conditions")
        .and_then(Value::as_array)
        .ok_or_else(|| MethodError::invalid("an operator needs conditions"))?;
    match operator.as_str() {
        Some("AND") => {
            for item in conditions {
                if !matches(item, condition)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Some("OR") => {
            for item in conditions {
                if matches(item, condition)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Some("NOT") => {
            for item in conditions {
                if matches(item, condition)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Err(MethodError::new("unsupportedFilter")),
    }
}

/// Apply `position`/`anchor`/`anchorOffset`/`limit` to the full result
/// list; the response fields `position`, `ids`, `total`, `limit` and
/// `canCalculateChanges`.
pub(crate) fn page(ids: Vec<String>, args: &Map<String, Value>) -> Result<Value, MethodError> {
    let total = ids.len();
    page_of_first(ids, total, args)
}

/// [`page`], when `ids` are only the first of `total` results, but reach to the
/// end of the page.
fn page_of_first(
    ids: Vec<String>,
    all: usize,
    args: &Map<String, Value>,
) -> Result<Value, MethodError> {
    let total = ids.len();
    let limit = super::uint_arg(args, "limit")?.map(|limit| limit as usize);
    let start = match args.get("anchor").and_then(Value::as_str) {
        Some(anchor) => {
            let index = ids
                .iter()
                .position(|id| id == anchor)
                .ok_or_else(|| MethodError::new("anchorNotFound"))?;
            let offset = args
                .get("anchorOffset")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            (index as i64).saturating_add(offset).max(0) as usize
        }
        None => {
            let position = match args.get("position") {
                None | Some(Value::Null) => 0,
                Some(value) => value
                    .as_i64()
                    .ok_or_else(|| MethodError::invalid("position must be an integer"))?,
            };
            if position < 0 {
                (total as i64 + position).max(0) as usize
            } else {
                position as usize
            }
        }
    };
    let start = start.min(total);
    let end = limit.map_or(total, |limit| start.saturating_add(limit).min(total));
    let mut response = json!({
        "canCalculateChanges": false,
        "position": start,
        "ids": ids[start..end],
    });
    if super::bool_arg(args, "calculateTotal")? {
        response["total"] = json!(all);
    }
    Ok(response)
}

pub(crate) fn cannot_calculate(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    ctx.account(&args)?;
    Err(MethodError::new("cannotCalculateChanges"))
}

fn contains(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// The subject without reply and forward prefixes, for sorting.
fn base_subject(subject: &str) -> String {
    let mut subject = subject.trim();
    loop {
        let lower = subject.to_ascii_lowercase();
        let stripped = ["re:", "fwd:", "fw:", "aw:", "sv:", "vs:"]
            .iter()
            .find(|prefix| lower.starts_with(*prefix))
            .map(|prefix| subject[prefix.len()..].trim_start());
        match stripped {
            Some(rest) => subject = rest,
            None => return subject.to_lowercase(),
        }
    }
}

/// How many of the first results a page needs, `None` for all of them.
/// `anchor` is where the anchor was found, if there is one and it was.
fn needed(args: &Map<String, Value>, anchor: Option<usize>) -> Option<usize> {
    let limit = usize::try_from(args.get("limit")?.as_u64()?).ok()?;
    let start = match args.get("anchor").and_then(Value::as_str) {
        Some(_) => {
            let offset = args
                .get("anchorOffset")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            // The anchor itself has to be found, however far before it the
            // page starts.
            let index = anchor?;
            usize::try_from((index as i64).checked_add(offset)?.max(0)).ok()?
        }
        None => match args.get("position") {
            None | Some(Value::Null) => 0,
            Some(value) => usize::try_from(value.as_i64()?).ok()?,
        },
    };
    start.checked_add(limit)
}

/// The filter of one Email/query.
struct Filter<'a> {
    ctx: &'a Ctx,
    account: &'a Account,
    conn: &'a SqliteConnection,
    filter: Option<&'a Value>,
    /// The emails of each thread, for conditions and sorts about threads.
    threads: HashMap<String, Vec<Candidate>>,
    /// Text of a message's bodies, read on demand.
    bodies: RefCell<HashMap<String, String>>,
}

fn unsupported() -> MethodError {
    MethodError::new("unsupportedFilter")
}

/// Call `look` for every property of every `FilterCondition`.
fn each_condition(filter: &Value, look: &mut dyn FnMut(&str, &Value)) {
    let Some(object) = filter.as_object() else {
        return;
    };
    if object.contains_key("operator") {
        let conditions = object.get("conditions").and_then(Value::as_array);
        for item in conditions.into_iter().flatten() {
            each_condition(item, look);
        }
    } else {
        for (key, value) in object {
            look(key, value);
        }
    }
}

impl Filter<'_> {
    fn matches(&self, email: &Candidate) -> Result<bool, MethodError> {
        let Some(filter) = self.filter else {
            return Ok(true);
        };
        matches(filter, &|condition| {
            for (key, value) in condition {
                if !self.condition(key, value, email)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    /// Whether the filter is an error for some email. Which ones that is
    /// depends on the emails, as a condition is only looked at when those
    /// before it leave the answer open. So with such a filter every email is
    /// tried, and otherwise the answer needs only those that may match.
    fn may_fail(&self) -> bool {
        fn well_formed(filter: &Value) -> bool {
            let Some(object) = filter.as_object() else {
                return false;
            };
            let Some(operator) = object.get("operator") else {
                return true;
            };
            matches!(operator.as_str(), Some("AND" | "OR" | "NOT"))
                && object
                    .get("conditions")
                    .and_then(Value::as_array)
                    .is_some_and(|items| items.iter().all(well_formed))
        }
        let Some(filter) = self.filter else {
            return false;
        };
        let nothing = Candidate::default();
        let mut fails = !well_formed(filter);
        // Whether a value is acceptable does not depend on the email.
        each_condition(filter, &mut |key, value| {
            fails |= self.condition(key, value, &nothing).is_err();
        });
        fails
    }

    /// Whether one of the conditions has a property `which` picks.
    fn uses(&self, which: fn(&str) -> bool) -> bool {
        let mut uses = false;
        if let Some(filter) = self.filter {
            each_condition(filter, &mut |key, _| uses |= which(key));
        }
        uses
    }

    fn mailbox(&self, id: &str) -> String {
        self.ctx.resolve_id(id).unwrap_or_else(|| id.to_string())
    }

    /// A mailbox every matching email is in, and whether every one is unread.
    fn required(&self) -> (Option<String>, bool) {
        fn look(filter: &Value, mailbox: &mut Option<String>, unseen: &mut bool) {
            match filter.get("operator").and_then(Value::as_str) {
                None => {
                    if let Some(id) = filter.get("inMailbox").and_then(Value::as_str) {
                        mailbox.get_or_insert_with(|| id.to_string());
                    }
                    *unseen |= filter
                        .get("notKeyword")
                        .and_then(Value::as_str)
                        .is_some_and(|keyword| keyword_to_flag(keyword) == "\\Seen");
                }
                Some("AND") => {
                    let conditions = filter.get("conditions").and_then(Value::as_array);
                    for item in conditions.into_iter().flatten() {
                        look(item, mailbox, unseen);
                    }
                }
                Some(_) => {}
            }
        }
        let (mut mailbox, mut unseen) = (None, false);
        if let Some(filter) = self.filter {
            look(filter, &mut mailbox, &mut unseen);
        }
        (mailbox.map(|id| self.mailbox(&id)), unseen)
    }

    /// Whether the filter is only that an email is in one mailbox.
    fn is_one_mailbox(&self) -> bool {
        self.filter
            .and_then(Value::as_object)
            .is_some_and(|filter| filter.len() == 1 && filter.contains_key("inMailbox"))
    }

    /// The first copy of an email the user may read.
    fn message(&self, email: &Candidate) -> Option<Vec<u8>> {
        let ids = std::slice::from_ref(&email.email_id);
        let rows = store::emails(
            self.conn,
            &self.ctx.app.mail_root,
            &self.account.domain,
            &self.account.localpart,
            ids,
        )
        .ok()?;
        let copy = rows
            .iter()
            .flat_map(|row| &row.copies)
            .find(|copy| self.account.reads(&copy.mailbox_id))?;
        rmail_common::maildir::read_message_file(&copy.path).ok()
    }

    fn body_contains(&self, email: &Candidate, needle: &str) -> bool {
        let mut bodies = self.bodies.borrow_mut();
        let text = bodies.entry(email.email_id.clone()).or_insert_with(|| {
            let Some(data) = self.message(email) else {
                return String::new();
            };
            let root = mime::parse(&data);
            let lists = mime::body_lists(&root);
            let mut text = String::new();
            for id in lists.text.iter().chain(&lists.html) {
                if let Some(part) = root.find(id) {
                    let part_text = part.text(&data);
                    if part.content_type == "text/html" {
                        text.push_str(&rmail_common::mime::snippet(&part_text));
                    } else {
                        text.push_str(&part_text);
                    }
                    text.push('\n');
                }
            }
            text
        });
        contains(text, needle)
    }

    fn condition(&self, key: &str, value: &Value, email: &Candidate) -> Result<bool, MethodError> {
        let text = || value.as_str().ok_or_else(unsupported);
        let number = || value.as_u64().ok_or_else(unsupported);
        let date = || parse_utc_date(text()?).ok_or_else(unsupported);
        let flag = || text().map(keyword_to_flag);
        let thread = || self.threads.get(&email.thread_id).into_iter().flatten();
        Ok(match key {
            "inMailbox" => {
                let id = self.mailbox(text()?);
                email.copies.iter().any(|(mailbox, _)| *mailbox == id)
            }
            "inMailboxOtherThan" => {
                let ids = value
                    .as_array()
                    .ok_or_else(unsupported)?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|id| self.mailbox(id))
                    .collect::<HashSet<_>>();
                email
                    .copies
                    .iter()
                    .any(|(mailbox, _)| !ids.contains(mailbox))
            }
            "before" => email.received_at < date()?,
            "after" => email.received_at >= date()?,
            "minSize" => email.size >= number()?,
            "maxSize" => email.size < number()?,
            "hasKeyword" => email.has_flag(&flag()?),
            "notKeyword" => !email.has_flag(&flag()?),
            "allInThreadHaveKeyword" => {
                let flag = flag()?;
                thread().all(|other| other.has_flag(&flag))
            }
            "someInThreadHaveKeyword" => {
                let flag = flag()?;
                thread().any(|other| other.has_flag(&flag))
            }
            "noneInThreadHaveKeyword" => {
                let flag = flag()?;
                !thread().any(|other| other.has_flag(&flag))
            }
            "hasAttachment" => value.as_bool().ok_or_else(unsupported)? == email.has_attachment,
            "from" => contains(&email.from, text()?),
            "to" => contains(&email.to, text()?),
            "cc" => contains(&email.cc, text()?),
            "bcc" => contains(&email.bcc, text()?),
            "subject" => contains(&email.subject, text()?),
            "body" => self.body_contains(email, text()?),
            "text" => {
                let needle = text()?;
                [
                    &email.subject,
                    &email.from,
                    &email.to,
                    &email.cc,
                    &email.bcc,
                ]
                .iter()
                .any(|field| contains(field, needle))
                    || self.body_contains(email, needle)
            }
            "header" => {
                let pair = value.as_array().ok_or_else(unsupported)?;
                let name = pair
                    .first()
                    .and_then(Value::as_str)
                    .ok_or_else(unsupported)?;
                let wanted = pair.get(1).and_then(Value::as_str);
                self.message(email).is_some_and(|data| {
                    mime::parse(&data).headers.iter().any(|header| {
                        header.name.eq_ignore_ascii_case(name)
                            && wanted.is_none_or(|wanted| {
                                contains(&mime::as_text(&header.value), wanted)
                            })
                    })
                })
            }
            _ => return Err(unsupported()),
        })
    }
}

/// Conditions that read message files.
fn reads_files(key: &str) -> bool {
    matches!(key, "body" | "text" | "header")
}

/// Conditions and sorts about all emails of a thread.
fn about_threads(key: &str) -> bool {
    key.contains("InThread")
}

/// Conditions and sorts that need more of an email than its id, thread, time
/// received and copies.
fn needs_fields(key: &str) -> bool {
    matches!(
        key,
        "minSize"
            | "maxSize"
            | "size"
            | "sentAt"
            | "hasAttachment"
            | "from"
            | "to"
            | "cc"
            | "bcc"
            | "subject"
            | "text"
    )
}

/// Conditions and sorts that need an email's mailboxes or flags.
fn needs_copies(key: &str) -> bool {
    key.contains("Mailbox") || key.contains("Keyword")
}

/// One `Comparator` of a sort.
struct Comparator {
    property: String,
    ascending: bool,
    flag: String,
}

/// What a comparator compares.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Number(Option<i64>),
    Text(String),
    Flag(bool),
}

impl Comparator {
    fn key(&self, email: &Candidate, filter: &Filter) -> Key {
        let mut thread = filter.threads.get(&email.thread_id).into_iter().flatten();
        match self.property.as_str() {
            "receivedAt" => Key::Number(Some(email.received_at)),
            "sentAt" => Key::Number(email.sent_at),
            "size" => Key::Number(Some(email.size as i64)),
            "from" => Key::Text(email.from.to_lowercase()),
            "to" => Key::Text(email.to.to_lowercase()),
            "subject" => Key::Text(base_subject(&email.subject)),
            "hasKeyword" => Key::Flag(email.has_flag(&self.flag)),
            "allInThreadHaveKeyword" => Key::Flag(thread.all(|other| other.has_flag(&self.flag))),
            _ => Key::Flag(thread.any(|other| other.has_flag(&self.flag))),
        }
    }
}

fn comparators(args: &Map<String, Value>) -> Result<Vec<Comparator>, MethodError> {
    let Some(sort) = args.get("sort").filter(|sort| !sort.is_null()) else {
        return Ok(vec![Comparator {
            property: "receivedAt".to_string(),
            ascending: false,
            flag: String::new(),
        }]);
    };
    sort.as_array()
        .ok_or_else(|| MethodError::invalid("sort must be a list"))?
        .iter()
        .map(|comparator| {
            let property = comparator
                .get("property")
                .and_then(Value::as_str)
                .ok_or_else(|| MethodError::invalid("a comparator needs a property"))?;
            if !EMAIL_SORT_OPTIONS.contains(&property) {
                return Err(MethodError::new("unsupportedSort"));
            }
            let flag = comparator
                .get("keyword")
                .and_then(Value::as_str)
                .map(keyword_to_flag);
            if property.contains("Keyword") && flag.is_none() {
                return Err(MethodError::invalid("keyword sorts need a keyword"));
            }
            Ok(Comparator {
                property: property.to_string(),
                ascending: comparator
                    .get("isAscending")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                flag: flag.unwrap_or_default(),
            })
        })
        .collect()
}

/// The order the emails can be read in to get the result in its order, when
/// the rest of the result is not needed to know its beginning.
///
/// Not when a condition reads message files: the emails are read in one
/// snapshot, and nobody can store mail while that is open.
fn stops_early(filter: &Filter, sort: &[Comparator]) -> Option<ReceivedOrder> {
    match sort {
        [only]
            if only.property == "receivedAt"
                && !filter.uses(reads_files)
                && !filter.uses(about_threads) =>
        {
            Some(match only.ascending {
                true => ReceivedOrder::OldestFirst,
                false => ReceivedOrder::NewestFirst,
            })
        }
        _ => None,
    }
}

/// The start of the result up to the end of the page, read in its order.
fn first_results(
    filter: &Filter,
    scan: &Scan,
    collapse: bool,
    args: &Map<String, Value>,
) -> Result<Value, MethodError> {
    let one_mailbox = scan.mailbox.filter(|_| filter.is_one_mailbox());
    // An argument that is not acceptable is reported with the page.
    let with_total = super::bool_arg(args, "calculateTotal").unwrap_or(false);
    // Counting is left to the database where it can do that.
    let counted = one_mailbox.filter(|id| !collapse && filter.account.reads(id));
    let anchor = args.get("anchor").and_then(Value::as_str);
    let mut needed_ids = needed(args, None);
    let (mut ids, mut threads, mut total) = (Vec::new(), HashSet::new(), 0);
    let mut failed = None;
    store::scan(filter.conn, scan, |email| {
        if one_mailbox.is_none() {
            match filter.matches(&email) {
                Ok(true) => {}
                Ok(false) => return Ok(true),
                Err(error) => {
                    failed = Some(error);
                    return Ok(false);
                }
            }
        }
        if collapse && !threads.insert(email.thread_id) {
            return Ok(true);
        }
        total += 1;
        if needed_ids.is_none_or(|needed| ids.len() < needed) {
            if anchor.is_some_and(|anchor| anchor == email.email_id) {
                needed_ids = needed(args, Some(ids.len()));
            }
            ids.push(email.email_id);
        }
        let complete = needed_ids.is_some_and(|needed| ids.len() >= needed);
        Ok(!complete || (with_total && counted.is_none()))
    })?;
    if let Some(error) = failed {
        return Err(error);
    }
    if with_total && let Some(mailbox) = counted {
        total = store::count_in_mailbox(filter.conn, mailbox)?;
    }
    page_of_first(ids, total, args)
}

/// All results in their order: the id and thread of each email.
fn all_results(
    filter: &Filter,
    emails: Vec<Candidate>,
    sort: Result<Vec<Comparator>, MethodError>,
) -> Result<Vec<(String, String)>, MethodError> {
    let mut matching = Vec::new();
    for email in emails {
        if filter.matches(&email)? {
            matching.push(email);
        }
    }
    let sort = sort?;
    let mut keyed = matching
        .into_iter()
        .map(|email| {
            let keys = sort
                .iter()
                .map(|comparator| comparator.key(&email, filter))
                .collect::<Vec<_>>();
            (keys, email.email_id, email.thread_id)
        })
        .collect::<Vec<_>>();
    keyed.sort_by(|(a, a_id, _), (b, b_id, _)| {
        sort.iter()
            .zip(a.iter().zip(b))
            .map(|(comparator, (a, b))| match comparator.ascending {
                true => a.cmp(b),
                false => b.cmp(a),
            })
            .find(|order| order.is_ne())
            .unwrap_or_else(|| a_id.cmp(b_id))
    });
    Ok(keyed
        .into_iter()
        .map(|(_, id, thread)| (id, thread))
        .collect())
}

pub(crate) fn email_query(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let account = ctx.account(&args)?;
    let conn = ctx.open(&account)?;
    let reads = |mailbox_id: &str| account.reads(mailbox_id);
    let mut filter = Filter {
        ctx,
        account: &account,
        conn: &conn,
        filter: args.get("filter").filter(|filter| !filter.is_null()),
        threads: HashMap::new(),
        bodies: RefCell::default(),
    };
    let sort = comparators(&args);
    let collapse = super::bool_arg(&args, "collapseThreads");
    let may_fail = filter.may_fail();
    let (mailbox, unseen) = match may_fail {
        true => (None, false),
        false => filter.required(),
    };
    let uses = |which: fn(&str) -> bool| {
        filter.uses(which) || sort.iter().flatten().any(|by| which(&by.property))
    };
    let threads = uses(about_threads);
    let mut scan = Scan {
        mailbox: mailbox.as_deref(),
        unseen: unseen && mailbox.is_some(),
        reads: &reads,
        order: ReceivedOrder::NewestFirst,
        fields: uses(needs_fields),
        copies: uses(needs_copies),
    };

    // What fits together is read in one snapshot. While that is open nobody
    // can store mail, so message files are read after it.
    let snapshot = store::snapshot(&conn)?;
    let state = store::state(&conn)?;
    let mut response = match (&sort, &collapse) {
        (Ok(sort), Ok(collapse)) if !may_fail && let Some(order) = stops_early(&filter, sort) => {
            scan.order = order;
            scan.copies &= !filter.is_one_mailbox();
            first_results(&filter, &scan, *collapse, &args)?
        }
        _ => {
            let mut emails = Vec::new();
            store::scan(&conn, &scan, |email| {
                emails.push(email);
                Ok(true)
            })?;
            if threads {
                let everything = Scan {
                    mailbox: None,
                    unseen: false,
                    copies: true,
                    fields: false,
                    ..scan
                };
                store::scan(&conn, &everything, |email| {
                    let thread = filter.threads.entry(email.thread_id.clone());
                    thread.or_default().push(email);
                    Ok(true)
                })?;
            }
            drop(snapshot);
            // By id, so that a filter that is an error for several emails
            // always gives the same one.
            emails.sort_by(|a, b| a.email_id.cmp(&b.email_id));
            let mut results = all_results(&filter, emails, sort)?;
            if collapse? {
                let mut seen = HashSet::new();
                results.retain(|(_, thread)| seen.insert(thread.clone()));
            }
            page(results.into_iter().map(|(id, _)| id).collect(), &args)?
        }
    };
    response["accountId"] = json!(account.id);
    response["queryState"] = json!(account.state(state));
    Ok(vec![("Email/query".to_string(), response)])
}

#[cfg(test)]
#[path = "query_tests.rs"]
mod tests;
