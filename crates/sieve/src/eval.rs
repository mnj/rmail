//! Runs a compiled script against a message and collects the resulting actions.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, FixedOffset};
use rmail_common::maildir::normalize_mailbox_name;

use crate::ast::*;
use crate::date::{DatePart, Zone, parse_offset};
use crate::host::Host;
use crate::matching::{Work, cost, count_matches, matches_any, truncated};
use crate::message::{Field, Message, split_address};
use crate::parser::plain_address;
use crate::text::{Piece, Text};
use crate::{Error, Script, TrackedId};

const MAX_ACTIONS: usize = 64;
const MAX_REDIRECTS: usize = 4;
const MAX_FLAGS: usize = 64;
const MAX_FLAG_BYTES: usize = 128;
/// All flags together, so a variable holds them.
const MAX_FLAG_LIST_BYTES: usize = 4000;
const MAX_VARIABLES: usize = 256;
/// Message IDs one run may leave behind.
const MAX_TRACKED: usize = 32;
/// What it costs to change the zone of a date and write a part of it.
const DATE: usize = 1024;
/// What the variables in one command or test may add to its strings.
const MAX_EXPANSION: usize = 1 << 20;

/// What the delivery agent should do. `Keep` is always present when the
/// message should land in the inbox, including the implicit keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Keep {
        flags: Vec<String>,
    },
    FileInto {
        folder: String,
        flags: Vec<String>,
        /// The special-use attribute to give the folder if it has to be
        /// created.
        special_use: Option<String>,
    },
    Redirect {
        address: String,
    },
    Discard,
    /// Refuse the message, with a reason for the sender. Never together with
    /// other actions. `extended` is `ereject` (RFC 5429 section 2).
    Reject {
        reason: String,
        extended: bool,
    },
    Vacation(Vacation),
}

/// What a run decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub actions: Vec<Action>,
    /// What `duplicate` asked about, to be remembered once the message is
    /// delivered.
    pub tracked: Vec<TrackedId>,
}

struct Run<'a, 'm> {
    host: &'a dyn Host,
    msg: &'a Message<'m>,
    flags: Vec<String>,
    actions: Vec<Action>,
    implicit_keep: bool,
    stopped: bool,
    work: Work,
    /// Whether matches are kept for `${1}` and the like.
    captures: bool,
    variables: HashMap<String, String>,
    /// `${0}`, `${1}` and so on, from the last successful match.
    matched: Vec<String>,
    /// When the run first asked for the time.
    now: Option<DateTime<FixedOffset>>,
    tracked: Vec<TrackedId>,
}

pub(crate) fn run(script: &Script, msg: &Message<'_>, host: &dyn Host) -> Result<Outcome, Error> {
    run_with(Work::new(), script, msg, host).0
}

/// The outcome, and the work after the run.
pub(crate) fn run_with(
    work: Work,
    script: &Script,
    msg: &Message<'_>,
    host: &dyn Host,
) -> (Result<Outcome, Error>, Work) {
    let mut state = Run {
        host,
        msg,
        flags: Vec::new(),
        actions: Vec::new(),
        implicit_keep: true,
        stopped: false,
        work,
        captures: script.variables,
        variables: HashMap::new(),
        matched: Vec::new(),
        now: None,
        tracked: Vec::new(),
    };
    let done = state.whole(&script.commands).map(|()| Outcome {
        actions: state.actions,
        tracked: state.tracked,
    });
    (done, state.work)
}

/// The mailbox of a `keep` or `fileinto`, however its name is written.
fn target(action: &Action) -> Option<String> {
    match action {
        Action::Keep { .. } => Some("INBOX".to_string()),
        Action::FileInto { folder, .. } => {
            Some(normalize_mailbox_name(folder).unwrap_or_else(|_| folder.clone()))
        }
        _ => None,
    }
}

/// Script or message text in an error, which ends up in the log.
fn excerpt(text: &str) -> String {
    format!("{:?}", text.chars().take(100).collect::<String>())
}

/// The flags a list names: strings are split at spaces, repeats and names
/// IMAP would refuse are left out (RFC 5232 section 2).
fn normalize(work: &mut Work, flags: &[String]) -> Result<Vec<String>, Error> {
    work.spend(16 * cost(flags))?;
    let mut seen = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut length = 0;
    for flag in flags.iter().flat_map(|f| f.split_whitespace()) {
        if out.len() >= MAX_FLAGS || length + flag.len() > MAX_FLAG_LIST_BYTES {
            break;
        }
        if valid_flag(flag) && seen.insert(flag.to_ascii_lowercase()) {
            length += flag.len() + 1;
            out.push(flag.to_string());
        }
    }
    Ok(out)
}

/// A keyword (an IMAP atom) or a system flag a client may set.
fn valid_flag(flag: &str) -> bool {
    if let Some(system) = flag.strip_prefix('\\') {
        return ["answered", "flagged", "deleted", "seen", "draft"]
            .iter()
            .any(|known| system.eq_ignore_ascii_case(known));
    }
    !flag.is_empty()
        && flag.len() <= MAX_FLAG_BYTES
        && flag
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
}

/// Apply the modifiers of `set`, sorted (RFC 5229 section 4.1).
fn modified(mut value: String, modifiers: &[Modifier]) -> String {
    let first = |value: &str, change: fn(&mut str)| {
        let mut value = value.to_string();
        // Changing the ASCII case of a first character that is not ASCII
        // does nothing.
        let end = value.chars().next().map_or(0, char::len_utf8);
        change(&mut value[..end]);
        value
    };
    for modifier in modifiers {
        value = match modifier {
            Modifier::Lower => value.to_ascii_lowercase(),
            Modifier::Upper => value.to_ascii_uppercase(),
            Modifier::LowerFirst => first(&value, str::make_ascii_lowercase),
            Modifier::UpperFirst => first(&value, str::make_ascii_uppercase),
            Modifier::QuoteWildcard => {
                let mut out = String::with_capacity(value.len());
                for c in value.chars() {
                    if matches!(c, '*' | '?' | '\\') {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out
            }
            Modifier::Length => value.chars().count().to_string(),
        };
    }
    value
}

impl<'a, 'm> Run<'a, 'm> {
    /// `text` with its variables filled in, `room` being what they may still
    /// add. A megabyte of references to a long variable would otherwise make
    /// gigabytes.
    fn fill(&mut self, text: &Text, room: &mut usize) -> Result<String, Error> {
        let mut out = String::new();
        for piece in &text.pieces {
            let value = match piece {
                Piece::Literal(text) => text,
                Piece::Variable(name) => self.variables.get(name).map_or("", String::as_str),
                Piece::Match(index) => self.matched.get(*index).map_or("", String::as_str),
            };
            self.work.spend(value.len() + 32)?;
            if !matches!(piece, Piece::Literal(_)) {
                *room = room
                    .checked_sub(value.len())
                    .ok_or(Error::Limit("variables make a string too long"))?;
            }
            out.push_str(value);
        }
        Ok(out)
    }

    fn expand(&mut self, text: &Text) -> Result<String, Error> {
        self.fill(text, &mut { MAX_EXPANSION })
    }

    fn expand_all(&mut self, texts: &[Text]) -> Result<Vec<String>, Error> {
        let mut room = MAX_EXPANSION;
        texts
            .iter()
            .map(|text| self.fill(text, &mut room))
            .collect()
    }

    fn set_variable(&mut self, name: &str, value: &str) -> Result<(), Error> {
        if self.variables.len() >= MAX_VARIABLES && !self.variables.contains_key(name) {
            return Err(Error::Limit("too many variables"));
        }
        self.variables
            .insert(name.to_string(), truncated(value).to_string());
        Ok(())
    }

    /// The flags in a variable, or the current ones.
    fn flags_in(&mut self, variable: Option<&str>) -> Result<Vec<String>, Error> {
        match variable {
            None => Ok(self.flags.clone()),
            Some(name) => {
                let value = self.variables.get(name);
                normalize(&mut self.work, value.map_or(&[], std::slice::from_ref))
            }
        }
    }

    /// The flags of a `:flags` argument, or the current ones.
    fn flags_for(&mut self, flags: Option<&[Text]>) -> Result<Vec<String>, Error> {
        match flags {
            None => Ok(self.flags.clone()),
            Some(flags) => {
                let flags = self.expand_all(flags)?;
                normalize(&mut self.work, &flags)
            }
        }
    }

    fn push(&mut self, action: Action) -> Result<(), Error> {
        if self.actions.len() >= MAX_ACTIONS {
            return Err(Error::Limit("too many actions"));
        }
        // A sender told the message was refused must not find it was read,
        // forwarded or answered (RFC 5429 section 2.3).
        let rejects = |action: &Action| matches!(action, Action::Reject { .. });
        if self.actions.iter().any(rejects) || (rejects(&action) && !self.actions.is_empty()) {
            return Err(Error::Runtime(
                "the script refuses the message and does something else with it".to_string(),
            ));
        }
        self.actions.push(action);
        Ok(())
    }

    /// Keep or file the message. One folder gets one copy, however often a
    /// script names it (RFC 5228 section 2.10.3), with the flags given last
    /// (RFC 5232 section 3).
    fn store(&mut self, action: Action) -> Result<(), Error> {
        // Each of the earlier ones is looked at.
        self.work.spend(128 * MAX_ACTIONS)?;
        let mailbox = target(&action);
        let earlier = self
            .actions
            .iter_mut()
            .find(|earlier| target(earlier) == mailbox);
        match earlier {
            Some(earlier) => *earlier = action,
            None => self.push(action)?,
        }
        Ok(())
    }

    /// Everything, the implicit keep included.
    fn whole(&mut self, commands: &[Cmd]) -> Result<(), Error> {
        if self.msg.header_cut() {
            return Err(Error::Limit("the message header is too large"));
        }
        self.exec(commands)?;
        // An explicit copy in the inbox (`fileinto :copy`) is that copy.
        let in_inbox = |action: &Action| target(action).as_deref() == Some("INBOX");
        if self.implicit_keep && !self.actions.iter().any(in_inbox) {
            let flags = self.flags.clone();
            self.actions.push(Action::Keep { flags });
        }
        Ok(())
    }

    fn exec(&mut self, commands: &[Cmd]) -> Result<(), Error> {
        for command in commands {
            if self.stopped {
                return Ok(());
            }
            self.work.spend(128)?;
            match command {
                Cmd::If {
                    branches,
                    otherwise,
                } => {
                    let mut taken = otherwise;
                    for (cond, then) in branches {
                        if self.test(cond)? {
                            taken = then;
                            break;
                        }
                    }
                    self.exec(taken)?;
                }
                Cmd::Keep { flags } => {
                    let flags = self.flags_for(flags.as_deref())?;
                    self.store(Action::Keep { flags })?;
                    self.implicit_keep = false;
                }
                Cmd::Reject { reason, extended } => {
                    let reason = self.expand(reason)?;
                    // Refusing it discards it too.
                    self.actions.retain(|action| *action != Action::Discard);
                    self.push(Action::Reject {
                        reason,
                        extended: *extended,
                    })?;
                    self.implicit_keep = false;
                }
                Cmd::Discard => {
                    self.work.spend(16 * MAX_ACTIONS)?;
                    if !matches!(self.actions.as_slice(), [Action::Reject { .. }])
                        && !self.actions.contains(&Action::Discard)
                    {
                        self.push(Action::Discard)?;
                    }
                    self.implicit_keep = false;
                }
                Cmd::Stop => self.stopped = true,
                Cmd::FileInto {
                    folder,
                    special_use,
                    copy,
                    flags,
                } => {
                    let flags = self.flags_for(flags.as_deref())?;
                    let mut folder = self.expand(folder)?;
                    let mut special_use = match special_use {
                        Some(attribute) => Some(self.expand(attribute)?),
                        None => None,
                    };
                    if let Some(attribute) = &special_use {
                        let found = self.mailboxes_for(attribute)?;
                        if !found.is_empty() {
                            // The named folder first, should it be one of them.
                            if !found.iter().any(|name| same_mailbox(name, &folder)) {
                                folder = found[0].clone();
                            }
                            special_use = None;
                        }
                    }
                    self.store(Action::FileInto {
                        folder,
                        flags,
                        special_use,
                    })?;
                    if !copy {
                        self.implicit_keep = false;
                    }
                }
                Cmd::Redirect { address, copy } => {
                    let address = self.expand(address)?;
                    if !plain_address(&address) {
                        return Err(Error::Runtime(format!(
                            "redirect to {}, which is no address",
                            excerpt(&address)
                        )));
                    }
                    self.work.spend(16 * MAX_ACTIONS + address.len())?;
                    let earlier: Vec<&String> = self
                        .actions
                        .iter()
                        .filter_map(|action| match action {
                            Action::Redirect { address } => Some(address),
                            _ => None,
                        })
                        .collect();
                    if !earlier.iter().any(|e| e.eq_ignore_ascii_case(&address)) {
                        if earlier.len() >= MAX_REDIRECTS {
                            return Err(Error::Limit("too many redirects"));
                        }
                        self.push(Action::Redirect { address })?;
                    }
                    if !copy {
                        self.implicit_keep = false;
                    }
                }
                Cmd::Set {
                    name,
                    value,
                    modifiers,
                } => {
                    let value = self.expand(value)?;
                    self.work.spend(8 * value.len())?;
                    self.set_variable(name, &modified(value, modifiers))?;
                }
                Cmd::Flags {
                    change,
                    variable,
                    flags,
                } => {
                    let named = self.expand_all(flags)?;
                    let mut current = self.flags_in(variable.as_deref())?;
                    match change {
                        FlagChange::Set => current = normalize(&mut self.work, &named)?,
                        FlagChange::Add => {
                            current.extend(named);
                            current = normalize(&mut self.work, &current)?;
                        }
                        FlagChange::Remove => {
                            self.work.spend(16 * cost(&named))?;
                            let remove: HashSet<String> = named
                                .iter()
                                .flat_map(|flags| flags.split_whitespace())
                                .map(str::to_ascii_lowercase)
                                .collect();
                            current.retain(|flag| !remove.contains(&flag.to_ascii_lowercase()));
                        }
                    }
                    match variable {
                        Some(name) => self.set_variable(name, &current.join(" "))?,
                        None => self.flags = current,
                    }
                }
                Cmd::Vacation(vacation) => {
                    // Replies with a handle each would otherwise multiply one
                    // message, whose sender may be forged (RFC 5230 section 4).
                    if self
                        .actions
                        .iter()
                        .any(|a| matches!(a, Action::Vacation(_)))
                    {
                        return Err(Error::Runtime("a second vacation action".to_string()));
                    }
                    let vacation = self.vacation(vacation)?;
                    self.push(Action::Vacation(vacation))?;
                }
            }
        }
        Ok(())
    }

    fn mailboxes_for(&mut self, special_use: &str) -> Result<Vec<String>, Error> {
        // Reads all the account's folders.
        self.work.spend(1 << 22)?;
        self.host.mailboxes_for(special_use)
    }

    fn vacation(&mut self, command: &VacationCmd) -> Result<Vacation, Error> {
        // One reply per sender and period is counted per handle. A handle or
        // reply that quotes the message would make every message a new one,
        // so what counts is the text before its variables are filled in.
        let varies = |text: &Option<Text>| text.as_ref().is_some_and(|t| t.constant().is_none());
        let handle = match &command.handle {
            Some(handle) => Some(handle.source()),
            None if varies(&command.subject) || command.reason.constant().is_none() => {
                Some(Vacation::key(
                    command.subject.as_ref().map(Text::source).as_deref(),
                    command.mime,
                    &command.reason.source(),
                ))
            }
            None => None,
        };
        let mut optional =
            |text: &Option<Text>| text.as_ref().map(|text| self.expand(text)).transpose();
        Ok(Vacation {
            subject: optional(&command.subject)?,
            from: optional(&command.from)?,
            reason: self.expand(&command.reason)?,
            days: command.days,
            addresses: self.expand_all(&command.addresses)?,
            mime: command.mime,
            handle,
        })
    }

    /// Whether an earlier message had this ID. The ones of this message do
    /// not count, so a script gets the same answer each time it asks (RFC
    /// 7352 section 3).
    fn duplicate(
        &mut self,
        handle: Option<&Text>,
        id: &UniqueId,
        seconds: u32,
        from_last: bool,
    ) -> Result<bool, Error> {
        let handle = match handle {
            Some(handle) => self.expand(handle)?,
            None => String::new(),
        };
        let id = match id {
            UniqueId::Text(text) => self.expand(text)?,
            UniqueId::Header(name) => {
                let found = self.headers(std::slice::from_ref(name), FieldIndex::All)?;
                match found.first().map(|field| field.text()) {
                    Some(id) if !id.is_empty() => id.to_string(),
                    // Without an ID there is nothing to recognise it by.
                    _ => return Ok(false),
                }
            }
        };
        // A query of the server's database. The ID is hashed for it, and
        // compared with the others below.
        self.work
            .spend((1 << 20) + 64 * (handle.len() + id.len()))?;
        let seen = seconds > 0 && self.host.seen_before(&handle, &id)?;
        let tracked = TrackedId {
            handle,
            id,
            seconds,
            from_last,
        };
        if seconds > 0 && !self.tracked.contains(&tracked) {
            if self.tracked.len() >= MAX_TRACKED {
                return Err(Error::Limit("too many message IDs"));
            }
            self.tracked.push(tracked);
        }
        Ok(seen)
    }

    /// The headers called one of `names`. `index` counts them in the order
    /// they have in the message.
    fn headers(&mut self, names: &[Text], index: FieldIndex) -> Result<Vec<&'a Field>, Error> {
        let names = self.expand_all(names)?;
        self.work.spend(4 * cost(&names))?;
        let nth = match index {
            FieldIndex::All => None,
            FieldIndex::Nth { number, from_end } => {
                // All of them are put in order for it.
                self.work.spend(4 * self.msg.field_count())?;
                Some((usize::try_from(number - 1).unwrap_or(usize::MAX), from_end))
            }
        };
        let msg: &'a Message<'m> = self.msg;
        let found = msg.select(&names, nth);
        self.work.spend(32 * found.len())?;
        Ok(found)
    }

    fn matches<S: AsRef<str>>(
        &mut self,
        m: &Match,
        values: &[S],
        keys: &[Text],
    ) -> Result<bool, Error> {
        let keys = self.expand_all(keys)?;
        self.matches_keys(m, values, &keys)
    }

    fn matches_keys<S: AsRef<str>>(
        &mut self,
        m: &Match,
        values: &[S],
        keys: &[String],
    ) -> Result<bool, Error> {
        let Some(captured) = matches_any(&mut self.work, m, values, keys)? else {
            return Ok(false);
        };
        if self.captures && !captured.is_empty() {
            self.matched = captured;
        }
        Ok(true)
    }

    fn test(&mut self, test: &Test) -> Result<bool, Error> {
        self.work.spend(32)?;
        Ok(match test {
            Test::True => true,
            Test::False => false,
            Test::Not(inner) => !self.test(inner)?,
            Test::AllOf(tests) => {
                for test in tests {
                    if !self.test(test)? {
                        return Ok(false);
                    }
                }
                true
            }
            Test::AnyOf(tests) => {
                for test in tests {
                    if self.test(test)? {
                        return Ok(true);
                    }
                }
                false
            }
            Test::Exists(names) => {
                let names = self.expand_all(names)?;
                self.work.spend(4 * cost(&names))?;
                names.iter().all(|n| self.msg.has_header(n))
            }
            Test::Size { over, limit } => {
                let size = self.msg.size();
                if *over { size > *limit } else { size < *limit }
            }
            Test::Header {
                names,
                index,
                keys,
                m,
            } => {
                let values: Vec<&str> = self
                    .headers(names, *index)?
                    .iter()
                    .map(|field| field.text())
                    .collect();
                self.matches(m, &values, keys)?
            }
            Test::Address {
                part,
                names,
                index,
                keys,
                m,
            } => {
                let addresses: Vec<&str> = self
                    .headers(names, *index)?
                    .iter()
                    .flat_map(|field| field.addresses())
                    .map(String::as_str)
                    .collect();
                self.work.spend(cost(&addresses))?;
                let values: Vec<&str> = addresses
                    .into_iter()
                    .filter_map(|address| part_of(*part, address))
                    .collect();
                self.matches(m, &values, keys)?
            }
            Test::Envelope {
                part,
                names,
                keys,
                m,
            } => {
                let names = self.expand_all(names)?;
                let asked = |name: &str| names.iter().any(|n| n.eq_ignore_ascii_case(name));
                let from = asked("from").then_some(&self.msg.envelope_from);
                let to = asked("to").then_some(&self.msg.given_to);
                let addresses: Vec<&String> =
                    from.into_iter().chain(to.into_iter().flatten()).collect();
                self.work.spend(2 * cost(&names) + cost(&addresses))?;
                let values: Vec<&str> = addresses
                    .into_iter()
                    .filter_map(|address| part_of(*part, address))
                    .collect();
                self.matches(m, &values, keys)?
            }
            Test::Date {
                header,
                zone,
                part,
                keys,
                m,
            } => {
                let zone = match zone {
                    ZoneArg::Local => Zone::Local,
                    ZoneArg::Original => Zone::Original,
                    ZoneArg::Offset(text) => {
                        let text = self.expand(text)?;
                        Zone::Fixed(parse_offset(&text).ok_or_else(|| {
                            Error::Runtime(format!("{} is not a zone offset", excerpt(&text)))
                        })?)
                    }
                };
                let name = self.expand(part)?;
                let part = DatePart::parse(&name).ok_or_else(|| {
                    Error::Runtime(format!("unknown date part {}", excerpt(&name)))
                })?;
                let dates: Vec<_> = match header {
                    Some((name, index)) => {
                        let found = self.headers(std::slice::from_ref(name), *index)?;
                        self.work.spend(DATE * found.len())?;
                        found
                            .iter()
                            .filter_map(|field| field.date())
                            .map(|date| zone.shift(date))
                            .collect()
                    }
                    None => {
                        self.work.spend(DATE)?;
                        let now = *self.now.get_or_insert_with(|| self.host.now());
                        // The host's clock is in the server's zone already.
                        vec![match zone {
                            Zone::Fixed(_) => zone.shift(now),
                            _ => now,
                        }]
                    }
                };
                let values: Vec<String> = dates.iter().map(|date| part.of(date)).collect();
                self.matches(m, &values, keys)?
            }
            Test::Body { what, keys, m } => {
                let (parts, first) = self.msg.parts();
                if first {
                    // Decoded, converted and stripped of markup once.
                    self.work.spend(8 * parts.size())?;
                }
                self.work.spend(32 * parts.part_count())?;
                let keys = self.expand_all(keys)?;
                let types = match what {
                    BodyPart::Content(types) => self.expand_all(types)?,
                    _ => Vec::new(),
                };
                self.work.spend(4 * cost(&types))?;
                let work = &mut self.work;
                // Wildcards here set no variables (RFC 5173 section 6).
                match what {
                    BodyPart::Raw => matches_any(work, m, &parts.raw(), &keys)?,
                    BodyPart::Content(_) => matches_any(work, m, &parts.content(&types), &keys)?,
                    BodyPart::Text => matches_any(work, m, &parts.text(), &keys)?,
                }
                .is_some()
            }
            Test::Duplicate {
                handle,
                id,
                seconds,
                last,
            } => self.duplicate(handle.as_ref(), id, *seconds, *last)?,
            Test::MailboxExists(names) => {
                for name in &self.expand_all(names)? {
                    // Each is a query of the account's database.
                    self.work.spend(1 << 20)?;
                    if !self.host.mailbox_exists(name)? {
                        return Ok(false);
                    }
                }
                true
            }
            Test::SpecialUseExists {
                mailbox,
                attributes,
            } => {
                let mailbox = match mailbox {
                    Some(mailbox) => Some(self.expand(mailbox)?),
                    None => None,
                };
                for attribute in &self.expand_all(attributes)? {
                    let found = self.mailboxes_for(attribute)?;
                    let exists = match &mailbox {
                        Some(mailbox) => found.iter().any(|name| same_mailbox(name, mailbox)),
                        None => !found.is_empty(),
                    };
                    if !exists {
                        return Ok(false);
                    }
                }
                true
            }
            Test::String { source, keys, m } => {
                let source = self.expand_all(source)?;
                if let MatchKind::Count(rel) = m.kind {
                    // Empty strings do not count (RFC 5229 section 5).
                    let count = source.iter().filter(|text| !text.is_empty()).count();
                    return Ok(count_matches(rel, count, &self.expand_all(keys)?));
                }
                self.matches(m, &source, keys)?
            }
            Test::HasFlag { variables, keys, m } => {
                self.work.spend(cost(variables))?;
                let mut asked = HashSet::new();
                let mut flags = Vec::new();
                if variables.is_empty() {
                    flags = self.flags.clone();
                }
                for name in variables {
                    // Only variables that are set have any, so the flags are
                    // limited in number.
                    if self.variables.contains_key(name) && asked.insert(name) {
                        flags.extend(self.flags_in(Some(name))?);
                    }
                }
                // A string of several flags is a list of them here too.
                let keys = self.expand_all(keys)?;
                self.work.spend(16 * cost(&keys))?;
                let keys: Vec<String> = keys
                    .iter()
                    .flat_map(|key| key.split_whitespace())
                    .map(str::to_string)
                    .collect();
                self.matches_keys(m, &flags, &keys)?
            }
        })
    }
}

fn same_mailbox(name: &str, other: &str) -> bool {
    name == other || (name == "INBOX" && other.eq_ignore_ascii_case("INBOX"))
}

/// Between the user and the detail in a local part (RFC 5233 section 4
/// leaves the choice to the server).
const DETAIL_SEPARATOR: char = '+';

/// `None` when the address has no such part, which matches nothing.
fn part_of(part: AddrPart, address: &str) -> Option<&str> {
    let (local, domain) = split_address(address);
    Some(match part {
        AddrPart::All => address,
        AddrPart::LocalPart => local,
        AddrPart::Domain => domain,
        AddrPart::User => local
            .split_once(DETAIL_SEPARATOR)
            .map_or(local, |(user, _)| user),
        AddrPart::Detail => local.split_once(DETAIL_SEPARATOR)?.1,
    })
}
