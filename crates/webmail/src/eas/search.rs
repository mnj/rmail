//! Search (MS-ASCMD 2.2.1.16): mail in the user's folders, by text and
//! date, and people in the domain's address list.
//!
//! - Mail is matched as webmail matches it: the text as a whole in the
//!   sender, recipients, subject or body, through the full-text index where
//!   it can answer. Newest first.
//! - The address list is the read-only address book `rmail_common::directory`
//!   keeps for the people of a domain. A domain that has not opted in finds
//!   nobody.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use rmail_common::dav::store::{self, DIRECTORY_NAME, Kind};
use rmail_common::dav::text;
use rmail_common::imap_state::{Folder, Message};
use rmail_common::{directory, mime};
use rusqlite::Connection;

use super::commands::{Account, body_preference, email_data, server_id};
use super::pim::parse_time;
use super::state;
use super::wbxml::Element;
use crate::api::contacts;

/// The most results in one answer (MS-ASCMD 2.2.3.143.2).
const MAX_RESULTS: usize = 100;
/// Matches counted before a search stops looking for more.
const MAX_MATCHES: usize = 1000;
/// How long a search may read messages; it then answers with what it has.
const MAX_TIME: Duration = Duration::from_secs(20);
const MAX_TEXT_CHARS: usize = 256;

/// The statuses of a Store (MS-ASCMD 2.2.3.177.13).
const DONE: &str = "1";
const INVALID: &str = "2";
const TOO_COMPLEX: &str = "8";
const FOLDERS_CHANGED: &str = "11";
const OUT_OF_RANGE: &str = "12";

/// A page of results and how many there are in all.
type Found = (Vec<Element>, usize);

fn status(code: &str) -> Element {
    Element::text("Search:Status", code)
}

pub(super) fn search(account: &Account, request: Option<&Element>) -> anyhow::Result<Element> {
    let mut stores = request
        .map(|request| request.children_named("Search:Store"))
        .into_iter()
        .flatten();
    let (Some(store), None) = (stores.next(), stores.next()) else {
        return Ok(Element::new("Search:Search").with(status("3")));
    };
    let options = store.child("Search:Options");
    let mut answer = Element::new("Search:Store");
    let found = match range(options) {
        None => Err(OUT_OF_RANGE),
        Some((first, last)) => match store.value("Search:Name").as_deref() {
            Some("Mailbox") => mailbox(account, store, options, (first, last))?,
            Some("GAL") => people(account, store, options, (first, last))?,
            _ => Err(INVALID),
        }
        .map(|found| (first, found)),
    };
    match found {
        Err(code) => answer.push(status(code)),
        Ok((_, (results, _))) if results.is_empty() => {
            // Nothing is one empty result.
            answer.push(status(DONE));
            answer.push(Element::new("Search:Result"));
        }
        Ok((first, (results, total))) => {
            answer.push(status(DONE));
            let last = first + results.len() - 1;
            for result in results {
                answer.push(result);
            }
            answer.push(Element::text("Search:Range", format!("{first}-{last}")));
            answer.push(Element::text("Search:Total", total.to_string()));
        }
    }
    Ok(Element::new("Search:Search")
        .with(status("1"))
        .with(Element::new("Search:Response").with(answer)))
}

/// The results asked for, first and last, counted from 0.
fn range(options: Option<&Element>) -> Option<(usize, usize)> {
    let Some(range) = options.and_then(|options| options.value("Search:Range")) else {
        return Some((0, MAX_RESULTS - 1));
    };
    let (first, last) = range.trim().split_once('-')?;
    let (first, last): (usize, usize) = (first.trim().parse().ok()?, last.trim().parse().ok()?);
    (first <= last && last - first < MAX_RESULTS && last <= MAX_MATCHES).then_some((first, last))
}

/// The text to look for, on one line.
fn wanted(text: Option<String>) -> Option<String> {
    let text = text?.split_whitespace().collect::<Vec<_>>().join(" ");
    (!text.is_empty() && text.chars().count() <= MAX_TEXT_CHARS).then_some(text)
}

// ---------------------------------------------------------------------------
// Mail

/// What a mailbox query asks for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Query {
    text: Option<String>,
    /// Received after and before these times.
    after: Option<i64>,
    before: Option<i64>,
    folders: Vec<String>,
    /// Classes other than mail were asked for, and mail was not.
    no_mail: bool,
}

/// Read the query: conditions that must all hold. `Err` is the status to
/// refuse with.
fn query(store: &Element) -> Result<Query, &'static str> {
    let all = store
        .child("Search:Query")
        .and_then(|query| query.child("Search:And"))
        .ok_or(INVALID)?;
    let mut query = Query::default();
    let mut classes = Vec::new();
    let date = |condition: &Element| -> Result<i64, &'static str> {
        condition.child("Email:DateReceived").ok_or(TOO_COMPLEX)?;
        condition
            .value("Search:Value")
            .and_then(|value| parse_time(&value))
            .ok_or(INVALID)
    };
    for condition in &all.children {
        match (condition.ns, condition.name) {
            ("Search", "FreeText") if query.text.is_none() => {
                let text = all.value("Search:FreeText");
                query.text = Some(wanted(text).ok_or(INVALID)?);
            }
            ("AirSync", "Class") => classes.push(condition.text.clone().unwrap_or_default()),
            ("AirSync", "CollectionId") => query
                .folders
                .push(condition.text.clone().unwrap_or_default()),
            ("Search", "GreaterThan") => query.after = Some(date(condition)?),
            ("Search", "LessThan") => query.before = Some(date(condition)?),
            // Or, a conversation, or a second text.
            _ => return Err(TOO_COMPLEX),
        }
    }
    query.no_mail = !classes.is_empty() && !classes.iter().any(|class| class == "Email");
    if query.text.is_none() && query.after.is_none() && query.before.is_none() {
        return Err(INVALID);
    }
    Ok(query)
}

fn mailbox(
    account: &Account,
    store: &Element,
    options: Option<&Element>,
    (first, last): (usize, usize),
) -> anyhow::Result<Result<Found, &'static str>> {
    let query = match query(store) {
        Ok(query) => query,
        Err(code) => return Ok(Err(code)),
    };
    if query.no_mail {
        return Ok(Ok((Vec::new(), 0)));
    }
    let db = account.db()?;
    let folders = match folders(account, &db, &query, options)? {
        Ok(folders) => folders,
        Err(code) => return Ok(Err(code)),
    };
    let needle = query.text.as_deref().map(str::to_lowercase);
    // Every message in range with what the index knows of it.
    let mut candidates: Vec<(usize, Message, Option<bool>)> = Vec::new();
    for (index, folder) in folders.iter().enumerate() {
        let (info, messages) = account.messages(&folder.name)?;
        let uids = messages.iter().map(|message| message.uid);
        let uids = uids.collect::<Vec<_>>();
        let hits = needle.as_deref().and_then(|needle| {
            crate::api::decoded_hits(
                account.root(),
                &account.user.domain,
                &account.user.localpart,
                &info,
                &uids,
                needle,
            )
        });
        candidates.extend(
            messages
                .into_iter()
                .filter(|message| {
                    query.after.is_none_or(|after| message.internaldate > after)
                        && query
                            .before
                            .is_none_or(|before| message.internaldate < before)
                        && !message
                            .flags
                            .iter()
                            .any(|flag| flag.eq_ignore_ascii_case("\\Deleted"))
                })
                .map(|message| {
                    let hit = match &needle {
                        None => Some(true),
                        Some(_) => hits.as_ref().and_then(|hits| hits.lookup(message.uid)),
                    };
                    (index, message, hit)
                })
                .filter(|(_, _, hit)| *hit != Some(false)),
        );
    }
    candidates.sort_by(|(_, a, _), (_, b, _)| {
        b.internaldate.cmp(&a.internaldate).then(b.uid.cmp(&a.uid))
    });
    let deadline = Instant::now() + MAX_TIME;
    let preference = body_preference(options);
    let mut ids: HashMap<usize, String> = HashMap::new();
    let mut results = Vec::new();
    let mut total = 0;
    for (index, message, hit) in candidates {
        if total >= MAX_MATCHES || Instant::now() > deadline {
            break;
        }
        let matches = hit.unwrap_or_else(|| {
            std::fs::read(&message.path).is_ok_and(|raw| {
                crate::api::searchable(
                    &mime::parse_message(&raw),
                    needle.as_deref().unwrap_or_default(),
                )
            })
        });
        if !matches {
            continue;
        }
        if (first..=last).contains(&total) {
            let collection = match ids.get(&index) {
                Some(id) => id.clone(),
                None => {
                    let id = state::folder_id(&db, &folders[index].name)?;
                    ids.insert(index, id.clone());
                    id
                }
            };
            // One that was deleted just now is not counted.
            let Ok(data) = email_data("Search:Properties", &collection, &message, preference)
            else {
                continue;
            };
            results.push(
                Element::new("Search:Result")
                    .with(Element::text("AirSync:Class", "Email"))
                    .with(Element::text(
                        "Search:LongId",
                        server_id(&collection, message.uid),
                    ))
                    .with(Element::text("AirSync:CollectionId", collection))
                    .with(data),
            );
        }
        total += 1;
    }
    Ok(Ok((results, total)))
}

/// The folders a query is about: those named, with the ones below them
/// when asked for, or all of the user's own.
fn folders(
    account: &Account,
    db: &Connection,
    query: &Query,
    options: Option<&Element>,
) -> anyhow::Result<Result<Vec<Folder>, &'static str>> {
    let all = account.folders()?;
    if query.folders.is_empty() {
        return Ok(Ok(all));
    }
    let deep = options.is_some_and(|options| options.child("Search:DeepTraversal").is_some());
    let mut names = Vec::new();
    for id in &query.folders {
        match state::folder_name(db, id)? {
            Some(name) => names.push(name),
            None => return Ok(Err(FOLDERS_CHANGED)),
        }
    }
    Ok(Ok(all
        .into_iter()
        .filter(|folder| {
            names.iter().any(|name| {
                folder.name == *name
                    || (deep
                        && folder
                            .name
                            .strip_prefix(name.as_str())
                            .is_some_and(|rest| rest.starts_with('/')))
            })
        })
        .collect()))
}

// ---------------------------------------------------------------------------
// People

fn people(
    account: &Account,
    store: &Element,
    options: Option<&Element>,
    (first, last): (usize, usize),
) -> anyhow::Result<Result<Found, &'static str>> {
    let Some(needle) = wanted(store.value("Search:Query")) else {
        return Ok(Err(INVALID));
    };
    // The address book goes when the domain is opted out, but not at once.
    let domain = &account.user.domain;
    if !directory::enabled_domains(&account.state.db_path)?
        .iter()
        .any(|enabled| enabled.eq_ignore_ascii_case(domain))
    {
        return Ok(Ok((Vec::new(), 0)));
    }
    let conn = rmail_common::jmap::store::open(account.root(), domain, &account.user.localpart)?;
    let Some(book) = store::collections(&conn, Kind::AddressBook)?
        .into_iter()
        .find(|book| book.managed && book.name == DIRECTORY_NAME)
    else {
        return Ok(Ok((Vec::new(), 0)));
    };
    let needle = needle.to_lowercase();
    let mut found: Vec<(String, contacts::Fields, String)> = store::objects(&conn, &book)?
        .iter()
        .filter_map(|object| text::parse(&object.data).ok())
        .map(|card| contacts::fields_of(&card))
        .filter_map(|fields| {
            let address = fields.emails.first()?.value.clone();
            let name = if fields.full_name.trim().is_empty() {
                address.clone()
            } else {
                fields.full_name.trim().to_string()
            };
            Some((name, fields, address))
        })
        .filter(|(name, _, address)| {
            starts(name, &needle) || address.to_lowercase().starts_with(&needle)
        })
        .collect();
    found.sort_by_cached_key(|(name, _, address)| (name.to_lowercase(), address.clone()));
    let total = found.len();
    let picture = options.is_some_and(|options| options.child("Search:Picture").is_some());
    let results = found
        .into_iter()
        .skip(first)
        .take(last - first + 1)
        .map(|(name, fields, address)| {
            let alias = address.split('@').next().unwrap_or_default().to_string();
            let mut person = Element::new("Search:Properties")
                .with(Element::text("GAL:DisplayName", name))
                .with(Element::text("GAL:Alias", alias));
            for (tag, value) in [
                ("GAL:FirstName", fields.given),
                ("GAL:LastName", fields.family),
            ] {
                if !value.trim().is_empty() {
                    person.push(Element::text(tag, value));
                }
            }
            person.push(Element::text("GAL:EmailAddress", address));
            if picture {
                // There is none.
                person.push(Element::new("GAL:Picture").with(Element::text("GAL:Status", "173")));
            }
            Element::new("Search:Result").with(person)
        })
        .collect();
    Ok(Ok((results, total)))
}

/// Whether a name, from any of its words on, starts with `needle`.
fn starts(name: &str, needle: &str) -> bool {
    let name = name.to_lowercase();
    name.starts_with(needle)
        || name
            .char_indices()
            .filter(|(_, c)| !c.is_alphanumeric())
            .any(|(at, c)| name[at + c.len_utf8()..].starts_with(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_found_by_the_start_of_each_word() {
        for needle in ["ann", "ann k", "k\u{f8}hl", "smith", "o'b"] {
            assert!(starts("Ann K\u{f8}hl-Smith O'Brien", needle), "{needle}");
        }
        assert!(!starts("Ann Smith", "nn"));
        assert!(!starts("", "a"));
    }

    fn asked(conditions: Vec<Element>) -> Result<Query, &'static str> {
        let mut all = Element::new("Search:And");
        all.children = conditions;
        query(&Element::new("Search:Store").with(Element::new("Search:Query").with(all)))
    }

    #[test]
    fn queries_are_read_or_refused() {
        let date = |tag: &str, value: &str| {
            Element::new(tag)
                .with(Element::new("Email:DateReceived"))
                .with(Element::text("Search:Value", value))
        };
        let free = |text: &str| Element::text("Search:FreeText", text);
        assert_eq!(
            asked(vec![
                Element::text("AirSync:Class", "Email"),
                Element::text("AirSync:CollectionId", "7"),
                free("  two \r\n words "),
                date("Search:GreaterThan", "1970-01-01T00:01:00.000Z"),
            ])
            .unwrap(),
            Query {
                text: Some("two words".into()),
                after: Some(60),
                before: None,
                folders: vec!["7".into()],
                no_mail: false,
            }
        );
        assert!(
            asked(vec![Element::text("AirSync:Class", "SMS"), free("x")])
                .unwrap()
                .no_mail
        );
        assert_eq!(asked(vec![free(" ")]), Err(INVALID));
        assert_eq!(asked(vec![free(&"x".repeat(300))]), Err(INVALID));
        assert_eq!(asked(Vec::new()), Err(INVALID));
        assert_eq!(
            asked(vec![date("Search:LessThan", "yesterday")]),
            Err(INVALID)
        );
        assert_eq!(
            asked(vec![Element::new("Search:Or").with(free("x"))]),
            Err(TOO_COMPLEX)
        );
        assert_eq!(query(&Element::new("Search:Store")), Err(INVALID));
        let ranged = |text: &str| {
            range(Some(
                &Element::new("Search:Options").with(Element::text("Search:Range", text)),
            ))
        };
        assert_eq!(range(None), Some((0, 99)));
        assert_eq!(ranged("10-19"), Some((10, 19)));
        for bad in [
            "",
            "5",
            "9-3",
            "0-100",
            "-1-4",
            "0-99999999999999999999",
            "1200-1210",
        ] {
            assert_eq!(ranged(bad), None, "{bad}");
        }
    }
}
