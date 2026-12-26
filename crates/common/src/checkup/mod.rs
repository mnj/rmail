//! The security and setup check: is this server safe, reachable and backed
//! up, and what should its administrator do next?
//!
//! `rmail_ctl doctor` and the admin console's overview show the same list, so
//! there is one set of rules and one way to gather what they judge:
//!
//! 1. [`Local::gather`] reads the settings, the database and the file system.
//! 2. [`probe`] asks the network: DNS, the server's own ports, its spam and
//!    virus scanners and the policies it publishes.
//! 3. [`evaluate`] turns both into a [`Report`]. It is a pure function, so
//!    the same facts always give the same answers.
//!
//! None of this changes anything: the database is opened so that it refuses
//! writes, and no mail is sent. The checks contact no third party either.
//! What only a third party can tell (does port 25 work outwards, is the
//! address on a blocklist) is taken from [`outbound::Observed`], which the
//! console's scheduled deliverability test leaves behind.

mod access;
mod chain;
mod deadline;
mod dismissed;
mod domains;
pub mod guide;
pub(crate) mod kept;
mod local;
pub mod outbound;
pub mod presets;
mod probe;
pub mod sending;
mod server;
mod spf;

use serde::Serialize;

pub use dismissed::{dismiss, restore};
pub use local::{
    Backups, Local, Memory, PACKAGED_BACKUPS, QUOTA_WARNING_PERCENT, free_space, known_backups,
};
pub use probe::{Options, Ports, Probes, look_up, probe, reach_clamav, reach_rspamd, try_ports};
pub(crate) use server::advise_owner;

use crate::shell;
use crate::terminal::printable;

#[cfg(test)]
mod applied;
#[cfg(test)]
mod guide_tests;
#[cfg(test)]
mod tests;

/// What a check found, the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Something does not work or is unsafe now.
    Problem,
    /// It will go wrong, or part of it does.
    Warning,
    /// It works, and could be better. May be dismissed.
    Advice,
    /// There was no telling, and the detail says why.
    NotChecked,
    Ok,
}

/// How to put a finding right.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Fix {
    /// What to do, in a sentence.
    pub text: String,
    /// The console page where it is done, by its name there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<&'static str>,
    /// The setting to show on the settings page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setting: Option<&'static str>,
    /// Commands that do it, to be run on the server in this order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
}

impl Fix {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    fn page(mut self, page: &'static str) -> Self {
        self.page = Some(page);
        self
    }

    fn setting(mut self, key: &'static str) -> Self {
        self.page = Some("settings");
        self.setting = Some(key);
        self
    }

    fn also(mut self, text: &str) -> Self {
        self.text.push_str(text);
        self
    }

    fn command(mut self, command: impl Into<String>) -> Self {
        self.commands.push(command.into());
        self
    }

    /// `form` with `values` in it, see [`shell::command`].
    fn command_with(self, form: &str, values: &[&str]) -> Self {
        self.command_if(shell::command(form, values))
    }

    /// A command, unless something in it cannot be written for a shell.
    fn command_if(mut self, command: Option<String>) -> Self {
        const NONE: &str = " A command is not given here: there is a character in it that a terminal could take for something else.";
        match command {
            Some(command) => self.commands.push(command),
            None if self.text.ends_with(NONE) => {}
            None => self.text.push_str(NONE),
        }
        self
    }
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    /// Never changes between versions. A check made per domain carries it:
    /// `spf:example.com`.
    pub id: String,
    pub title: String,
    pub result: Outcome,
    /// What it means for this server.
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<Fix>,
    /// The administrator does not want this advice.
    pub dismissed: bool,
    /// What it is about, to notice when that changes after it was dismissed.
    #[serde(skip)]
    extent: dismissed::Extent,
}

/// Why a check that needs the network has no result.
const SKIPPED: &str = "This needs the network, which was left out of this run.";

/// Why a check that needs DNS has no result while the ports were tried.
const NOT_ASKED: &str = "DNS has not been asked yet.";

// What some checks are about ([`Check::what`]), for [`guide`] to go by.

/// There is no key to sign the domain's mail with, whatever DNS says.
const NO_KEY: &str = "no_key";
/// Nothing is wrong here as far as it can be seen: the answer is found out
/// elsewhere, or comes by itself with another step.
const ELSEWHERE: &str = "elsewhere";
/// It was in order when somebody last looked, which is too long ago to say
/// that it is.
const EARLIER: &str = "earlier";

/// Text that quotes DNS, certificates or file names can be of any length.
const MAX_DETAIL_CHARS: usize = 900;
/// A fix may end in a record to publish, of which half would do harm. One
/// that is longer than this is not shown at all.
const MAX_FIX_CHARS: usize = 4000;

impl Check {
    pub(crate) fn new(id: &str, title: &str, result: Outcome, detail: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            result,
            detail: detail.into(),
            fix: None,
            dismissed: false,
            extent: dismissed::Extent::default(),
        }
    }

    /// Which of several pieces of advice this is, where a check has more.
    fn what(mut self, what: impl Into<String>) -> Self {
        self.extent.what = what.into();
        self
    }

    /// Whom or what the advice names. It is shown again when one is added.
    pub(crate) fn names<T: Into<String>>(mut self, names: impl IntoIterator<Item = T>) -> Self {
        self.extent.names = names.into_iter().map(Into::into).collect();
        self
    }

    /// How much of it there is. It is shown again when that is clearly more.
    fn amount(mut self, amount: u64) -> Self {
        self.extent.amount = amount;
        self
    }

    fn fix(mut self, fix: Fix) -> Self {
        self.fix = Some(fix);
        self
    }

    /// Whom or what a check is about, as part of its id.
    fn about(mut self, subject: &str) -> Self {
        self.id = format!("{}:{subject}", self.id);
        self
    }

    /// Whom or what a finding names, one by one.
    pub(crate) fn named(&self) -> &std::collections::BTreeSet<String> {
        &self.extent.names
    }

    /// The domain or other subject in the id.
    pub fn subject(&self) -> Option<&str> {
        self.id.split_once(':').map(|(_, subject)| subject)
    }

    fn cleaned(mut self) -> Self {
        self.title = clip(&printable(&self.title), 200);
        self.detail = clip(&printable(&self.detail), MAX_DETAIL_CHARS);
        if let Some(fix) = &mut self.fix {
            fix.text = clip(&printable(&fix.text), MAX_FIX_CHARS);
            // Neither shortened nor changed, as another command than the one
            // that was meant may do harm.
            fix.commands
                .retain(|command| printable(command) == *command);
        }
        self
    }
}

fn clip(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

/// How many checks ended each way. Dismissed ones are counted apart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub problems: usize,
    pub warnings: usize,
    pub advice: usize,
    pub not_checked: usize,
    pub ok: usize,
    pub dismissed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub version: &'static str,
    pub hostname: String,
    /// When the server's own state was read, in Unix seconds.
    pub checked_at: i64,
    /// When DNS and the ports were last asked; they may be remembered for a
    /// while. `None` when they were left out.
    pub looked_up_at: Option<i64>,
    pub summary: Summary,
    /// The worst first.
    pub checks: Vec<Check>,
}

impl Report {
    /// `rmail_ctl doctor`'s exit status: 0 when nothing is wrong (there may
    /// be advice), 1 for warnings, 2 for problems. 3 is for a check that
    /// could not be run at all.
    pub fn exit_code(&self) -> u8 {
        if self.summary.problems > 0 {
            2
        } else {
            u8::from(self.summary.warnings > 0)
        }
    }

    /// The check `id`, if it can be dismissed now: it is advice.
    pub fn dismissible(&self, id: &str) -> anyhow::Result<&Check> {
        match self.checks.iter().find(|check| check.id == id) {
            Some(check) if check.result == Outcome::Advice => Ok(check),
            Some(_) => anyhow::bail!("only advice can be dismissed"),
            None => anyhow::bail!("there is no check with this id"),
        }
    }

    /// Only what concerns `domain`, and whether what is known of it could be
    /// read.
    pub fn for_domain(mut self, domain: &str) -> Self {
        self.checks.retain(|check| {
            check.subject() == Some(domain)
                || (check.id == server::DATA_READABLE && check.result == Outcome::Problem)
        });
        self.summary = summarize(&self.checks);
        self
    }
}

fn summarize(checks: &[Check]) -> Summary {
    let mut summary = Summary::default();
    for check in checks {
        *match check.result {
            _ if check.dismissed => &mut summary.dismissed,
            Outcome::Problem => &mut summary.problems,
            Outcome::Warning => &mut summary.warnings,
            Outcome::Advice => &mut summary.advice,
            Outcome::NotChecked => &mut summary.not_checked,
            Outcome::Ok => &mut summary.ok,
        } += 1;
    }
    summary
}

/// Judge what was found. Without `probes` the checks that need the network
/// say that they were left out.
pub fn evaluate(local: &Local, probes: Option<&Probes>) -> Report {
    let mut checks = server::checks(local, probes);
    checks.extend(domains::checks(local, probes));
    let mut checks = checks
        .into_iter()
        .map(|check| {
            let mut check = check.cleaned();
            // Only advice can be set aside. When it grows into a warning, or
            // is about more than it was, it is shown again.
            check.dismissed = check.result == Outcome::Advice
                && local
                    .dismissed
                    .iter()
                    .flatten()
                    .any(|(id, seen)| *id == check.id && seen.includes(&check.extent));
            check
        })
        .collect::<Vec<_>>();
    // Stable, so that checks of one kind stay in the order they were made.
    checks.sort_by_key(|check| (check.dismissed, check.result));
    Report {
        version: env!("CARGO_PKG_VERSION"),
        hostname: local.config.global.server_hostname(),
        checked_at: local.now,
        looked_up_at: probes.filter(|probes| probes.asked).map(|probes| probes.at),
        summary: summarize(&checks),
        checks,
    }
}

/// How many of a list are named.
const SHOWN: usize = 5;

/// `items` in a sentence: the first few, and how many more there are.
fn listed<T: AsRef<str>>(items: &[T]) -> String {
    let names = items
        .iter()
        .take(SHOWN)
        .map(|item| clip(item.as_ref(), 120))
        .collect::<Vec<_>>();
    match (names.as_slice(), items.len().saturating_sub(SHOWN)) {
        ([], _) => String::new(),
        ([only], 0) => only.clone(),
        ([rest @ .., last], 0) => format!("{} and {last}", rest.join(", ")),
        (names, more) => format!("{} and {more} more", names.join(", ")),
    }
}

/// `1 message`, `2 messages`.
fn plural(count: u64, one: &str) -> String {
    match (count, one) {
        (1, _) => format!("1 {one}"),
        (_, "mailbox") => format!("{count} mailboxes"),
        (_, "copy") => format!("{count} copies"),
        _ => format!("{count} {one}s"),
    }
}

fn days(seconds: i64) -> i64 {
    seconds.div_euclid(86_400)
}

/// How long ago `then` was, roughly.
fn ago(now: i64, then: i64) -> String {
    match now.saturating_sub(then) {
        ..60 => "just now".to_string(),
        _ => format!("{} ago", between(then, now)),
    }
}

/// How long it is from `then` to `now`, roughly.
fn between(then: i64, now: i64) -> String {
    let seconds = now.saturating_sub(then).max(0);
    let count = |unit: i64, name: &str| plural((seconds / unit) as u64, name);
    match seconds {
        0..60 => "less than a minute".to_string(),
        60..7_200 => count(60, "minute"),
        7_200..172_800 => count(3_600, "hour"),
        _ => count(86_400, "day"),
    }
}
