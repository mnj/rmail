//! Runs a compiled script against a message and collects the resulting actions.

use crate::ast::*;
use crate::host::Host;
use crate::matching::{Work, matches_any};
use crate::message::{Message, header_text, parse_addresses, split_address};
use crate::{Error, Script};

const MAX_ACTIONS: usize = 64;
const MAX_REDIRECTS: usize = 4;
const MAX_FLAGS: usize = 64;
const MAX_FLAG_BYTES: usize = 128;

/// What the delivery agent should do. `Keep` is always present when the
/// message should land in the inbox, including the implicit keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Keep { flags: Vec<String> },
    FileInto { folder: String, flags: Vec<String> },
    Redirect { address: String },
    Discard,
    Vacation(Vacation),
}

/// What a run decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub actions: Vec<Action>,
}

struct Run<'a, 'm> {
    host: &'a dyn Host,
    msg: &'a Message<'m>,
    flags: Vec<String>,
    actions: Vec<Action>,
    implicit_keep: bool,
    redirects: usize,
    stopped: bool,
    /// `keep`, `fileinto` and `redirect` run so far, repeats included.
    deliveries: usize,
    work: Work,
}

pub(crate) fn run(
    script: &Script,
    msg: &Message<'_>,
    host: &dyn Host,
) -> Result<Outcome, Error> {
    let mut state = Run {
        host,
        msg,
        flags: Vec::new(),
        actions: Vec::new(),
        implicit_keep: true,
        redirects: 0,
        stopped: false,
        deliveries: 0,
        work: Work::default(),
    };
    state.exec(&script.commands)?;
    if state.implicit_keep {
        let flags = state.flags.clone();
        state.actions.push(Action::Keep { flags });
    }
    Ok(Outcome {
        actions: state.actions,
    })
}

/// The flags a list names: strings are split at spaces, repeats and names
/// IMAP would refuse are left out (RFC 5232 section 2).
fn normalize(flags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for flag in flags.iter().flat_map(|f| f.split_whitespace()) {
        if out.len() >= MAX_FLAGS {
            break;
        }
        if valid_flag(flag) && !out.iter().any(|f| f.eq_ignore_ascii_case(flag)) {
            out.push(flag.to_string());
        }
    }
    out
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

impl Run<'_, '_> {
    fn push(&mut self, action: Action) -> Result<(), Error> {
        if self.actions.len() >= MAX_ACTIONS {
            return Err(Error::Limit("too many actions"));
        }
        self.actions.push(action);
        Ok(())
    }

    fn count_delivery(&mut self) -> Result<(), Error> {
        self.deliveries += 1;
        if self.deliveries > MAX_ACTIONS {
            return Err(Error::Limit("too many actions"));
        }
        Ok(())
    }

    /// Keep or file the message. One folder gets one copy, however often a
    /// script names it (RFC 5228 section 2.10.3), with the flags given last
    /// (RFC 5232 section 3).
    fn store(&mut self, action: Action) -> Result<(), Error> {
        self.count_delivery()?;
        let earlier = self.actions.iter_mut().find(|a| match (a, &action) {
            (Action::Keep { .. }, Action::Keep { .. }) => true,
            (Action::FileInto { folder, .. }, Action::FileInto { folder: new, .. }) => {
                folder == new
            }
            _ => false,
        });
        match earlier {
            Some(earlier) => *earlier = action,
            None => self.push(action)?,
        }
        Ok(())
    }

    fn exec(&mut self, commands: &[Cmd]) -> Result<(), Error> {
        for command in commands {
            if self.stopped {
                return Ok(());
            }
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
                    let flags = flags
                        .as_deref()
                        .map_or_else(|| self.flags.clone(), normalize);
                    self.store(Action::Keep { flags })?;
                    self.implicit_keep = false;
                }
                Cmd::Discard => {
                    self.push(Action::Discard)?;
                    self.implicit_keep = false;
                }
                Cmd::Stop => self.stopped = true,
                Cmd::FileInto {
                    folder,
                    copy,
                    flags,
                } => {
                    let flags = flags
                        .as_deref()
                        .map_or_else(|| self.flags.clone(), normalize);
                    self.store(Action::FileInto {
                        folder: folder.clone(),
                        flags,
                    })?;
                    if !copy {
                        self.implicit_keep = false;
                    }
                }
                Cmd::Redirect { address, copy } => {
                    self.count_delivery()?;
                    self.redirects += 1;
                    if self.redirects > MAX_REDIRECTS {
                        return Err(Error::Limit("too many redirects"));
                    }
                    let duplicate = self.actions.iter().any(|a| {
                        matches!(a, Action::Redirect { address: x } if x.eq_ignore_ascii_case(address))
                    });
                    if !duplicate {
                        self.push(Action::Redirect {
                            address: address.clone(),
                        })?;
                    }
                    if !copy {
                        self.implicit_keep = false;
                    }
                }
                Cmd::SetFlag(flags) => self.flags = normalize(flags),
                Cmd::AddFlag(flags) => {
                    let mut all = self.flags.clone();
                    all.extend(flags.iter().cloned());
                    self.flags = normalize(&all);
                }
                Cmd::RemoveFlag(flags) => {
                    let remove = normalize(flags);
                    self.flags
                        .retain(|f| !remove.iter().any(|r| r.eq_ignore_ascii_case(f)));
                }
                Cmd::Vacation(vacation) => self.push(Action::Vacation(vacation.clone()))?,
            }
        }
        Ok(())
    }

    /// The headers called one of `names`, as sent.
    fn headers(&mut self, names: &[String]) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        for name in names {
            self.work.spend(self.msg.header_count())?;
            for value in self.msg.header_values(name) {
                // Decoding and address parsing cost more than comparing.
                self.work.spend(8 * value.len())?;
                out.push(value.to_string());
            }
        }
        Ok(out)
    }

    fn matches<S: AsRef<str>>(
        &mut self,
        m: &Match,
        values: &[S],
        keys: &[String],
    ) -> Result<bool, Error> {
        matches_any(&mut self.work, m, values, keys)
    }

    fn test(&mut self, test: &Test) -> Result<bool, Error> {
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
                self.work.spend(names.len() * self.msg.header_count())?;
                names.iter().all(|n| self.msg.has_header(n))
            }
            Test::Size { over, limit } => {
                let size = self.msg.size();
                if *over { size > *limit } else { size < *limit }
            }
            Test::Header { names, keys, m } => {
                let values: Vec<String> = self
                    .headers(names)?
                    .iter()
                    .map(|value| header_text(value))
                    .collect();
                self.matches(m, &values, keys)?
            }
            Test::Address {
                part,
                names,
                keys,
                m,
            } => {
                let values: Vec<String> = self
                    .headers(names)?
                    .iter()
                    .flat_map(|value| parse_addresses(value))
                    .map(|address| part_of(*part, &address))
                    .collect();
                self.matches(m, &values, keys)?
            }
            Test::Envelope {
                part,
                names,
                keys,
                m,
            } => {
                let values: Vec<String> = names
                    .iter()
                    .map(|n| {
                        let address = if n.eq_ignore_ascii_case("from") {
                            &self.msg.envelope_from
                        } else {
                            &self.msg.envelope_to
                        };
                        part_of(*part, address)
                    })
                    .collect();
                self.matches(m, &values, keys)?
            }
            Test::Body { what, keys, m } => {
                let msg = self.msg;
                // Decoding, converting and stripping markup, whatever of it
                // is not done yet.
                self.work.spend(2 * msg.parts().size())?;
                match what {
                    BodyPart::Raw => self.matches(m, &msg.parts().raw(), keys)?,
                    BodyPart::Content(types) => {
                        self.matches(m, &msg.parts().content(types), keys)?
                    }
                    BodyPart::Text => self.matches(m, &msg.parts().text(), keys)?,
                }
            }
            Test::MailboxExists(names) => {
                for name in names {
                    // Each is a query of the account's database.
                    self.work.spend(1 << 20)?;
                    if !self.host.mailbox_exists(name)? {
                        return Ok(false);
                    }
                }
                true
            }
            Test::HasFlag { keys, m } => {
                // A string of several flags is a list of them here too.
                let keys: Vec<String> = keys
                    .iter()
                    .flat_map(|key| key.split_whitespace())
                    .map(str::to_string)
                    .collect();
                let flags = self.flags.clone();
                self.matches(m, &flags, &keys)?
            }
        })
    }
}

fn part_of(part: AddrPart, address: &str) -> String {
    let (local, domain) = split_address(address);
    match part {
        AddrPart::All => address.to_string(),
        AddrPart::LocalPart => local.to_string(),
        AddrPart::Domain => domain.to_string(),
    }
}
