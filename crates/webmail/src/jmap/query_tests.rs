//! Email/query compared with a version that loads every email, on randomly
//! built mailboxes, and how much it reads of a large one.

use std::cmp::Ordering;

use rmail_common::jmap::store::EmailRow;
use rmail_common::sqlite_pool::work;
use rmail_common::{acl, imap_state};

use super::super::email::{scan_all, visible_emails};
use super::super::tests::{FRIEND, USER, state};
use super::super::{User, accounts, current_state};
use super::*;

const D: &str = "example.test";

fn every_email(ctx: &Ctx, account: &Account) -> Result<Vec<EmailRow>, MethodError> {
    let mut ids = Vec::new();
    scan_all(ctx, account, |email| {
        ids.push(email.email_id);
        true
    })?;
    visible_emails(ctx, account, &ids)
}

/// Text of a message's bodies, read on demand during one query.
struct Bodies<'a> {
    cache: HashMap<&'a str, String>,
}

impl<'a> Bodies<'a> {
    fn text(&mut self, row: &'a EmailRow) -> &str {
        self.cache.entry(&row.email_id).or_insert_with(|| {
            let Some(data) = row
                .copies
                .first()
                .and_then(|copy| rmail_common::maildir::read_message_file(&copy.path).ok())
            else {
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
        })
    }
}

fn headers_of(row: &EmailRow) -> Vec<mime::Header> {
    row.copies
        .first()
        .and_then(|copy| rmail_common::maildir::read_message_file(&copy.path).ok())
        .map(|data| {
            let root = mime::parse(&data);
            root.headers
        })
        .unwrap_or_default()
}

/// Email/query as it was before it read only what it needs: every email with
/// everything about it, filtered and sorted in memory.
fn reference(ctx: &mut Ctx, args: Map<String, Value>) -> MethodResult {
    let account = ctx.account(&args)?;
    let rows = every_email(ctx, &account)?;
    let threads = {
        let mut threads: HashMap<&str, Vec<&EmailRow>> = HashMap::new();
        for row in &rows {
            threads.entry(&row.thread_id).or_default().push(row);
        }
        threads
    };
    let keyword_arg = |value: &Value| {
        value
            .as_str()
            .map(keyword_to_flag)
            .ok_or_else(|| MethodError::new("unsupportedFilter"))
    };
    let filter = args
        .get("filter")
        .filter(|filter| !filter.is_null())
        .cloned();
    let mut matching: Vec<&EmailRow> = Vec::new();
    let bodies = std::cell::RefCell::new(Bodies {
        cache: HashMap::new(),
    });
    for row in &rows {
        let keep = match &filter {
            None => true,
            Some(filter) => matches(filter, &|condition| {
                for (key, value) in condition {
                    let text = || {
                        value
                            .as_str()
                            .ok_or_else(|| MethodError::new("unsupportedFilter"))
                    };
                    let ok = match key.as_str() {
                        "inMailbox" => {
                            let id = text()?;
                            let id = ctx.resolve_id(id).unwrap_or_else(|| id.to_string());
                            row.copies.iter().any(|copy| copy.mailbox_id == id)
                        }
                        "inMailboxOtherThan" => {
                            let ids = value
                                .as_array()
                                .ok_or_else(|| MethodError::new("unsupportedFilter"))?
                                .iter()
                                .filter_map(Value::as_str)
                                .map(|id| ctx.resolve_id(id).unwrap_or_else(|| id.to_string()))
                                .collect::<HashSet<_>>();
                            row.copies
                                .iter()
                                .any(|copy| !ids.contains(&copy.mailbox_id))
                        }
                        "before" => {
                            row.received_at
                                < parse_utc_date(text()?)
                                    .ok_or_else(|| MethodError::new("unsupportedFilter"))?
                        }
                        "after" => {
                            row.received_at
                                >= parse_utc_date(text()?)
                                    .ok_or_else(|| MethodError::new("unsupportedFilter"))?
                        }
                        "minSize" => {
                            row.size
                                >= value
                                    .as_u64()
                                    .ok_or_else(|| MethodError::new("unsupportedFilter"))?
                        }
                        "maxSize" => {
                            row.size
                                < value
                                    .as_u64()
                                    .ok_or_else(|| MethodError::new("unsupportedFilter"))?
                        }
                        "hasKeyword" => row.has_flag(&keyword_arg(value)?),
                        "notKeyword" => !row.has_flag(&keyword_arg(value)?),
                        "allInThreadHaveKeyword" => {
                            let flag = keyword_arg(value)?;
                            threads[row.thread_id.as_str()]
                                .iter()
                                .all(|other| other.has_flag(&flag))
                        }
                        "someInThreadHaveKeyword" => {
                            let flag = keyword_arg(value)?;
                            threads[row.thread_id.as_str()]
                                .iter()
                                .any(|other| other.has_flag(&flag))
                        }
                        "noneInThreadHaveKeyword" => {
                            let flag = keyword_arg(value)?;
                            !threads[row.thread_id.as_str()]
                                .iter()
                                .any(|other| other.has_flag(&flag))
                        }
                        "hasAttachment" => {
                            value
                                .as_bool()
                                .ok_or_else(|| MethodError::new("unsupportedFilter"))?
                                == row.has_attachment
                        }
                        "from" => contains(&row.from, text()?),
                        "to" => contains(&row.to, text()?),
                        "cc" => contains(&row.cc, text()?),
                        "bcc" => contains(&row.bcc, text()?),
                        "subject" => contains(&row.subject, text()?),
                        "body" => contains(bodies.borrow_mut().text(row), text()?),
                        "text" => {
                            let needle = text()?;
                            [&row.subject, &row.from, &row.to, &row.cc, &row.bcc]
                                .iter()
                                .any(|field| contains(field, needle))
                                || contains(bodies.borrow_mut().text(row), needle)
                        }
                        "header" => {
                            let pair = value
                                .as_array()
                                .ok_or_else(|| MethodError::new("unsupportedFilter"))?;
                            let name = pair
                                .first()
                                .and_then(Value::as_str)
                                .ok_or_else(|| MethodError::new("unsupportedFilter"))?;
                            let wanted = pair.get(1).and_then(Value::as_str);
                            headers_of(row).iter().any(|header| {
                                header.name.eq_ignore_ascii_case(name)
                                    && wanted.is_none_or(|wanted| {
                                        contains(&mime::as_text(&header.value), wanted)
                                    })
                            })
                        }
                        _ => return Err(MethodError::new("unsupportedFilter")),
                    };
                    if !ok {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?,
        };
        if keep {
            matching.push(row);
        }
    }

    let mut comparators: Vec<(String, bool, Option<String>)> = Vec::new();
    match args.get("sort").filter(|sort| !sort.is_null()) {
        None => comparators.push(("receivedAt".to_string(), false, None)),
        Some(sort) => {
            for comparator in sort
                .as_array()
                .ok_or_else(|| MethodError::invalid("sort must be a list"))?
            {
                let property = comparator
                    .get("property")
                    .and_then(Value::as_str)
                    .ok_or_else(|| MethodError::invalid("a comparator needs a property"))?;
                if !EMAIL_SORT_OPTIONS.contains(&property) {
                    return Err(MethodError::new("unsupportedSort"));
                }
                let keyword = comparator
                    .get("keyword")
                    .and_then(Value::as_str)
                    .map(keyword_to_flag);
                if property.contains("Keyword") && keyword.is_none() {
                    return Err(MethodError::invalid("keyword sorts need a keyword"));
                }
                let ascending = comparator
                    .get("isAscending")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                comparators.push((property.to_string(), ascending, keyword));
            }
        }
    }
    let compare = |a: &&EmailRow, b: &&EmailRow| -> Ordering {
        for (property, ascending, keyword) in &comparators {
            let flag = keyword.as_deref().unwrap_or_default();
            let order = match property.as_str() {
                "receivedAt" => a.received_at.cmp(&b.received_at),
                "sentAt" => a.sent_at.cmp(&b.sent_at),
                "size" => a.size.cmp(&b.size),
                "from" => a.from.to_lowercase().cmp(&b.from.to_lowercase()),
                "to" => a.to.to_lowercase().cmp(&b.to.to_lowercase()),
                "subject" => base_subject(&a.subject).cmp(&base_subject(&b.subject)),
                "hasKeyword" => a.has_flag(flag).cmp(&b.has_flag(flag)),
                "allInThreadHaveKeyword" => {
                    let all = |row: &EmailRow| {
                        threads[row.thread_id.as_str()]
                            .iter()
                            .all(|other| other.has_flag(flag))
                    };
                    all(a).cmp(&all(b))
                }
                _ => {
                    let some = |row: &EmailRow| {
                        threads[row.thread_id.as_str()]
                            .iter()
                            .any(|other| other.has_flag(flag))
                    };
                    some(a).cmp(&some(b))
                }
            };
            let order = if *ascending { order } else { order.reverse() };
            if order.is_ne() {
                return order;
            }
        }
        a.email_id.cmp(&b.email_id)
    };
    matching.sort_by(compare);
    if super::super::bool_arg(&args, "collapseThreads")? {
        let mut seen = HashSet::new();
        matching.retain(|row| seen.insert(row.thread_id.clone()));
    }
    let ids = matching
        .iter()
        .map(|row| row.email_id.clone())
        .collect::<Vec<_>>();
    let mut response = page(ids, &args)?;
    response["accountId"] = json!(account.id);
    response["queryState"] = json!(current_state(ctx, &account)?);
    Ok(vec![("Email/query".to_string(), response)])
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % sides
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.roll(from.len())].clone()
    }
}

const FLAGS: &[&str] = &["\\Seen", "\\seen", "\\Flagged", "$Work", "\\Draft"];
const WORDS: &[&str] = &["Alpha", "beta", "GAMMA", "Straße", "Ärger"];
const FOLDERS: &[&str] = &["INBOX", "Archive", "Team", "Team/Old"];

fn fill(root: &std::path::Path, local: &str, dice: &mut Dice, messages: usize) {
    for folder in ["Team", "Team/Old"] {
        let _ = imap_state::create_folder(root, D, local, folder);
    }
    for number in 0..messages {
        let earlier = dice.roll(number + 1);
        let data = format!(
            "From: {} <a@x.test>\r\nTo: {}@x.test\r\nSubject: {}{}\r\nMessage-ID: <{number}@x>\r\n\
             In-Reply-To: <{}@x>\r\nDate: {} Oct 2014 14:12:00 +0000\r\n\r\n{} {}\r\n",
            dice.pick(WORDS),
            dice.pick(&["b", "c", "B"]),
            dice.pick(&["", "Re: ", "Fwd: re: "]),
            dice.pick(WORDS),
            if dice.roll(3) == 0 { number } else { earlier },
            10 + dice.roll(3),
            dice.pick(WORDS),
            "x".repeat(dice.roll(4) * 40),
        );
        let mut flags = vec![dice.pick(FLAGS).to_string()];
        flags.truncate(dice.roll(3));
        // Many emails received in the same second, one folder much fuller.
        let date = (1_700_000_000 + dice.roll(6) as i64, 0);
        let folder = dice.pick(&["INBOX", "INBOX", "INBOX", "Archive", "Team"]);
        imap_state::append_message_with_internal_date(
            root,
            D,
            local,
            folder,
            data.as_bytes(),
            flags,
            Some(date),
        )
        .unwrap();
    }
    for _ in 0..messages / 4 {
        let (from, to) = (dice.pick(FOLDERS), dice.pick(FOLDERS));
        let (_, there) = imap_state::load_folder(root, D, local, from).unwrap();
        if there.is_empty() {
            continue;
        }
        let uid = there[dice.roll(there.len())].uid;
        match dice.roll(4) {
            0 => {
                imap_state::delete_messages_by_uid(root, D, local, from, &[uid]).unwrap();
            }
            1 => {
                let flags = vec![dice.pick(FLAGS).to_string()];
                imap_state::set_uid_flags(root, D, local, from, uid, flags).unwrap();
            }
            moves => {
                let moves = moves == 2 && from != to;
                imap_state::transfer_messages_by_uid(root, D, local, from, &[uid], to, moves)
                    .unwrap();
            }
        }
    }
}

fn condition(dice: &mut Dice, mailboxes: &[String]) -> Value {
    let word = |dice: &mut Dice| dice.pick(&["alpha", "ÄRG", "ß", "re", "zzz"]);
    let keyword = |dice: &mut Dice| dice.pick(&["$seen", "$flagged", "$work", "$SEEN", "none"]);
    let date = |dice: &mut Dice| super::super::utc_date(1_700_000_000 + dice.roll(7) as i64);
    let mut object = Map::new();
    for _ in 0..1 + dice.roll(2) {
        let (key, value) = match dice.roll(24) {
            0..=7 => ("inMailbox", json!(dice.pick(mailboxes))),
            8 => ("inMailboxOtherThan", json!([dice.pick(mailboxes), "x"])),
            9 => ("before", json!(date(dice))),
            10 => ("after", json!(date(dice))),
            11 => ("minSize", json!(200 + dice.roll(100))),
            12 => ("maxSize", json!(200 + dice.roll(100))),
            13 => ("hasKeyword", json!(keyword(dice))),
            14 | 15 => ("notKeyword", json!(keyword(dice))),
            16 => ("allInThreadHaveKeyword", json!(keyword(dice))),
            17 => ("someInThreadHaveKeyword", json!(keyword(dice))),
            18 => ("noneInThreadHaveKeyword", json!(keyword(dice))),
            19 => ("hasAttachment", json!(dice.roll(2) == 0)),
            20 => (
                dice.pick(&["from", "to", "cc", "subject"]),
                json!(word(dice)),
            ),
            21 => (dice.pick(&["body", "text"]), json!(word(dice))),
            22 => (
                "header",
                json!([dice.pick(&["subject", "x-no"]), word(dice)]),
            ),
            // Not acceptable, for some reason or other.
            _ => dice.pick(&[
                ("inMailbox", json!(5)),
                ("before", json!("yesterday")),
                ("minSize", json!("1")),
                ("header", json!([])),
                ("body", json!(null)),
                ("unknown", json!(true)),
            ]),
        };
        object.insert(key.to_string(), value);
    }
    Value::Object(object)
}

fn filter(dice: &mut Dice, mailboxes: &[String], depth: usize) -> Value {
    if depth == 0 || dice.roll(3) > 0 {
        return condition(dice, mailboxes);
    }
    let conditions = (0..dice.roll(4))
        .map(|_| filter(dice, mailboxes, depth - 1))
        .collect::<Vec<_>>();
    let operator = dice.pick(&["AND", "AND", "AND", "OR", "NOT", "XOR"]);
    match dice.roll(40) {
        0 => json!({"operator": operator}),
        1 => json!({"operator": 1, "conditions": conditions}),
        2 => json!([]),
        _ => json!({"operator": operator, "conditions": conditions}),
    }
}

fn arguments(dice: &mut Dice, account: &str, mailboxes: &[String], ids: &[String]) -> Value {
    let mut args = json!({"accountId": account});
    match dice.roll(6) {
        0 => {}
        1 | 2 => args["filter"] = json!({"inMailbox": dice.pick(mailboxes)}),
        _ => args["filter"] = filter(dice, mailboxes, 2),
    }
    if dice.roll(3) > 0 {
        let mut sort = Vec::new();
        for _ in 0..dice.roll(8).saturating_sub(4).max(1) {
            let mut by = json!({"property": "receivedAt", "isAscending": dice.roll(2) == 0});
            if dice.roll(3) == 0 {
                by["property"] = json!(dice.pick(EMAIL_SORT_OPTIONS));
                by["keyword"] = json!("$seen");
            }
            sort.push(by);
        }
        args["sort"] = match dice.roll(30) {
            0 => json!([{"property": "unknown"}]),
            1 => json!([]),
            _ => json!(sort),
        };
    }
    if dice.roll(3) == 0 {
        args["anchor"] = json!(dice.pick(ids));
        args["anchorOffset"] = json!(dice.roll(9) as i64 - 4);
    } else if dice.roll(3) > 0 {
        args["position"] = json!(dice.roll(ids.len() + 6) as i64 - 5);
    }
    if dice.roll(4) > 0 {
        args["limit"] = json!(dice.roll(8));
    }
    if dice.roll(30) == 0 {
        args[dice.pick(&["limit", "position", "collapseThreads", "calculateTotal"])] = json!("1");
    }
    for name in ["collapseThreads", "calculateTotal"] {
        if dice.roll(3) == 0 {
            args[name] = json!(true);
        }
    }
    args
}

fn context(state: &std::sync::Arc<crate::api::AppState>) -> Ctx {
    let user = User {
        address: USER.to_string(),
        domain: D.to_string(),
        localpart: "user".to_string(),
    };
    let accounts = accounts(state, &user).unwrap();
    Ctx::new(state.clone(), user, accounts)
}

#[test]
fn queries_answer_like_one_that_loads_everything() {
    let rounds = std::env::var("RMAIL_TEST_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(3);
    let (mut answers, mut errors) = (0, 0);
    for seed in 0..rounds {
        let td = tempfile::tempdir().unwrap();
        let state = state(&td, None);
        let mut dice = Dice(seed);
        for local in ["user", "friend"] {
            fill(&state.mail_root, local, &mut dice, 60);
        }
        // Three of the friend's folders are shared: two to read, one only to see.
        for (folder, rights) in [("Team", "lr"), ("INBOX", "lr"), ("Archive", "l")] {
            let folder = imap_state::find_folder(&state.mail_root, D, "friend", folder);
            acl::set_rights(
                &state.db_path,
                FRIEND,
                &folder.unwrap().unwrap().mailbox_id,
                USER,
                acl::Rights::parse(rights).unwrap(),
            )
            .unwrap();
        }
        let mut ctx = context(&state);
        assert_eq!(ctx.accounts.len(), 2);
        for account in ctx.accounts.clone() {
            let mut mailboxes = store::mailboxes(&ctx.open(&account).unwrap())
                .unwrap()
                .into_iter()
                .map(|mailbox| mailbox.mailbox_id)
                .collect::<Vec<_>>();
            mailboxes.extend(["nowhere".to_string(), "#created".to_string()]);
            ctx.created_ids
                .insert("created".to_string(), mailboxes[0].clone());
            ctx.account_by_id(&account.id).unwrap();
            let mut ids = Vec::new();
            scan_all(&ctx, &account, |email| {
                ids.push(email.email_id);
                true
            })
            .unwrap();
            ids.push("nothing".to_string());
            for _ in 0..400 {
                let args = arguments(&mut dice, &account.id, &mailboxes, &ids);
                let args = args.as_object().unwrap().clone();
                let expected = reference(&mut ctx, args.clone());
                let found = email_query(&mut ctx, args.clone());
                assert_eq!(found, expected, "seed {seed}: {}", Value::Object(args));
                match found {
                    Ok(_) => answers += 1,
                    Err(_) => errors += 1,
                }
            }
        }
    }
    assert!(answers > 1000 && errors > 100, "{answers} and {errors}");
}

/// The first page of a mailbox reads no more of ten times as many emails.
#[test]
fn a_page_does_not_read_the_whole_mailbox() {
    let td = tempfile::tempdir().unwrap();
    let state = state(&td, None);
    let steps = |local: &str, address: &str, messages: usize| {
        for number in 0..messages {
            imap_state::append_message_with_internal_date(
                &state.mail_root,
                D,
                local,
                "INBOX",
                format!("Message-ID: <{number}@x>\r\n\r\n").as_bytes(),
                Vec::new(),
                Some((1_700_000_000 + (number / 3) as i64, 0)),
            )
            .unwrap();
        }
        let user = User {
            address: address.to_string(),
            domain: D.to_string(),
            localpart: local.to_string(),
        };
        let accounts = accounts(&state, &user).unwrap();
        let mut ctx = Ctx::new(state.clone(), user, accounts);
        let account = ctx.accounts[0].clone();
        let conn = ctx.open(&account).unwrap();
        for _ in 0..2 {
            store::sync_account(&state.mail_root, D, local).unwrap();
        }
        let inbox = store::mailboxes(&conn)
            .unwrap()
            .into_iter()
            .find(|mailbox| mailbox.name == "INBOX")
            .unwrap()
            .mailbox_id;
        let page = json!({"filter": {"inMailbox": inbox}, "limit": 20});
        let unread = json!({"filter": {"operator": "AND", "conditions": [
            {"inMailbox": inbox}, {"notKeyword": "$seen"}]}, "limit": 20, "collapseThreads": true});
        let ids =
            email_query(&mut ctx, page.as_object().unwrap().clone()).unwrap()[0].1["ids"].clone();
        let database = imap_state::state_db_path(&state.mail_root, D, local);
        type Method = fn(&mut Ctx, Map<String, Value>) -> MethodResult;
        let requests: [(&str, Method, Value); 5] = [
            ("page", email_query, page),
            ("unread", email_query, unread),
            ("emails", super::super::email::get, json!({"ids": ids})),
            (
                "mailboxes without counts",
                super::super::mailbox::get,
                json!({"properties": ["name"]}),
            ),
            (
                "threads",
                super::super::thread::get,
                json!({"ids": ["T1", "T2"]}),
            ),
        ];
        requests
            .into_iter()
            .map(|(name, method, args)| {
                let args = args.as_object().unwrap().clone();
                let steps = work::least(&database, || {
                    method(&mut ctx, args.clone()).unwrap();
                });
                (name, steps)
            })
            .collect::<Vec<_>>()
    };
    let small = steps("user", USER, 100);
    let large = steps("friend", FRIEND, 1000);
    for ((name, small), (_, large)) in small.into_iter().zip(large) {
        assert!(large <= small + 20, "{name}: {small} steps, then {large}");
    }
}
