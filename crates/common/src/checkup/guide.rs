//! The setup guide: what there is to do on the way from a fresh installation
//! to a server that is safe and can send and receive, in an order that works.
//!
//! It has no rules of its own. A step is done when the checks of the
//! [`Report`] that belong to it say so, whoever did it and by whichever way,
//! so a guide that was left in the middle, two administrators and
//! `rmail_ctl` cannot disagree. Only what no check can tell is stored: that
//! the guide was put away, that a step was skipped, and how the settings that
//! a step changed were before.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::local::{Local, unix_now};
use super::{Check, EARLIER, ELSEWHERE, NO_KEY, Outcome, Report};

/// Made by the console when it starts, or when it is first written to.
/// Databases of earlier versions have none, see [`start`].
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS setup_guide (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        at INTEGER NOT NULL
    ) WITHOUT ROWID;
";
const PUT_AWAY: &str = "put_away";

/// In the order in which they are best done: what takes others the longest is
/// asked of them early, and nothing needs a later step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    TwoFactor,
    Name,
    Services,
    Certificate,
    Domain,
    Dkim,
    Dns,
    Filter,
    Backup,
    Test,
}

/// What a check has to say for a step to be done.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    /// It is in order, or its advice was dismissed.
    Settled,
    /// It works. There may be advice, and somebody has to have looked.
    Works,
    /// Nothing is known to be wrong.
    NoTrouble,
    /// There is a key, whatever else the check says.
    Key,
}

struct About {
    title: &'static str,
    /// What the step is for.
    why: &'static str,
    /// What happens when it is not done.
    without: &'static str,
    /// The checks that decide, by the part of their id before the subject.
    gates: &'static [(&'static str, Need)],
    /// Checks that are shown with it and do not hold it up.
    better: &'static [&'static str],
    /// The settings that may be changed from it.
    settings: &'static [&'static str],
}

impl Step {
    pub const ALL: [Self; 10] = [
        Self::TwoFactor,
        Self::Name,
        Self::Services,
        Self::Certificate,
        Self::Domain,
        Self::Dkim,
        Self::Dns,
        Self::Filter,
        Self::Backup,
        Self::Test,
    ];

    fn key(self) -> &'static str {
        match self {
            Self::TwoFactor => "two_factor",
            Self::Name => "name",
            Self::Services => "services",
            Self::Certificate => "certificate",
            Self::Domain => "domain",
            Self::Dkim => "dkim",
            Self::Dns => "dns",
            Self::Filter => "filter",
            Self::Backup => "backup",
            Self::Test => "test",
        }
    }

    fn of(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|step| step.key() == key)
    }

    /// The settings that may be changed from this step, and no others.
    pub fn settings(self) -> &'static [&'static str] {
        self.about().settings
    }

    pub fn title(self) -> &'static str {
        self.about().title
    }

    fn about(self) -> About {
        use Need::{Key, NoTrouble, Settled, Works};
        match self {
            Self::TwoFactor => About {
                title: "Protect your sign-in",
                why: "Whoever signs in here can read and change everybody's mail. Asking for a code from your phone as well keeps out somebody who guessed or stole the password.",
                without: "The password alone opens everything.",
                gates: &[("admin_two_factor", Settled)],
                better: &[],
                settings: &[],
            },
            Self::Name => About {
                title: "Name the server",
                why: "Other mail servers check who is calling: the name this server gives, its address in DNS and the name that this address leads back to have to belong together.",
                without: "Large providers refuse your mail or treat it as spam.",
                gates: &[
                    ("host_name", Works),
                    ("reverse_dns", Works),
                    ("outbound_port25", Works),
                    ("blocklists", Works),
                ],
                better: &[],
                settings: &["global.hostname"],
            },
            Self::Services => About {
                title: "Choose what the server offers",
                why: "Other mail servers, mail apps and browsers each connect to a port of their own. Only what you choose here can be reached from outside.",
                without: "As installed, no other server can deliver mail here.",
                gates: &[
                    ("services", Works),
                    ("listener_smtp", Works),
                    ("listener_submission", Settled),
                    ("listener_imap", Settled),
                    ("listener_web", Works),
                    ("listener_other", Works),
                    ("plaintext_sign_in", Works),
                    ("lmtp_exposed", Works),
                ],
                better: &[],
                // Only through a preset, which knows what must stay.
                settings: &[],
            },
            Self::Certificate => About {
                title: "Get a certificate",
                why: "The certificate proves to mail apps, browsers and other servers that they talk to your server, and makes encryption possible.",
                without: "Mail apps cannot sign in, and browsers warn people about your webmail.",
                gates: &[
                    ("certificate", Works),
                    ("certificate_key", Works),
                    ("certificate_in_use", NoTrouble),
                    ("certificate_renewal", NoTrouble),
                ],
                better: &[],
                settings: &["acme.enabled", "acme.email", "acme.domains"],
            },
            Self::Domain => About {
                title: "Add your domain and first mailbox",
                why: "The part after the @ of the first mailbox becomes a domain this server handles mail for. Each domain also needs the addresses postmaster and abuse, where others report trouble.",
                without: "There is nobody to deliver mail to.",
                gates: &[(super::domains::DOMAINS, Settled), ("postmaster", Settled)],
                better: &[],
                settings: &[],
            },
            Self::Dkim => About {
                title: "Sign outgoing mail",
                why: "A signature (DKIM) on every message shows that it really comes from your domain and was not changed on the way.",
                without: "Your mail ends up in the spam folder more often.",
                gates: &[("dkim", Key)],
                better: &[],
                settings: &[],
            },
            Self::Dns => About {
                title: "Add the DNS records",
                why: "DNS tells others where to deliver your domain's mail and which server may send it. You enter the records where you manage the domain; rMail cannot do that for you.",
                without: "No mail arrives, and what you send is distrusted.",
                gates: &[
                    ("mx", Settled),
                    ("spf", Works),
                    ("dkim", Works),
                    ("dmarc", Works),
                ],
                better: &["mta_sts", "tls_rpt", "autoconfig"],
                settings: &[],
            },
            Self::Filter => About {
                title: "Keep spam and forgeries out",
                why: "Decide what happens to spam and to mail that pretends to be from somebody else, and how much one account may send.",
                without: "All spam reaches the inbox, and one stolen password can ruin the server's reputation.",
                gates: &[
                    ("spam_filter", Settled),
                    ("dmarc_enforcement", Settled),
                    ("sender_alignment", Settled),
                    ("sending_limits", Settled),
                ],
                better: &["message_size"],
                settings: &[
                    "security.rspamd_enabled",
                    "security.clamav_enabled",
                    "security.dnsbl_zones",
                    "security.greylist_enabled",
                    "global.enforce_dmarc",
                    "security.submission_require_from_alignment",
                    "security.submission_max_messages_per_user_per_day",
                ],
            },
            Self::Backup => About {
                title: "Turn on backups",
                why: "A backup every night keeps a copy of all mail, accounts and settings.",
                without: "If the disk fails, everything is lost.",
                gates: &[("backup", Settled)],
                better: &["backup_offsite", "alerts"],
                settings: &[],
            },
            Self::Test => About {
                title: "Send and receive a message",
                why: "Only a real message shows that everything works together: one to an address at another provider, and an answer to it.",
                without: "You learn of a firewall in the way only when mail is missing.",
                gates: &[("outbound_delivered", Works), ("inbound_received", Works)],
                better: &["inbound_reachable", "queue"],
                settings: &[],
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Done,
    /// Something is still to be done.
    Open,
    /// Nothing is known to be missing, but there was no telling.
    Unknown,
    /// Another step comes first.
    Waiting,
    /// Set aside by the administrator, and not done by now either.
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepState {
    pub step: Step,
    pub title: &'static str,
    pub why: &'static str,
    pub without: &'static str,
    pub state: State,
    /// The step that has to come first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<Step>,
    /// Those that decide.
    pub checks: Vec<Check>,
    /// The first of them that is not content.
    #[serde(skip)]
    pub holding: Option<Check>,
    /// Those that do not hold it up.
    pub better: Vec<Check>,
    /// The way back from the last change of settings made from this step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<Undo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Guide {
    /// To be shown without being asked for.
    pub offered: bool,
    pub put_away: bool,
    /// Every step is done or skipped.
    pub finished: bool,
    /// Where to go on.
    pub next: Option<Step>,
    /// What was changed and is not in use yet, whichever step it was.
    pub restart: Option<Check>,
    /// Problems and warnings that belong to no step, so that nobody takes a
    /// server for fine because all steps are done.
    pub besides: Vec<Check>,
    /// Of the settings, for a change that was worked out from them.
    pub revision: u64,
    pub steps: Vec<StepState>,
}

/// What is stored about the guide.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Noted {
    put_away: bool,
    skipped: BTreeSet<Step>,
    undo: BTreeMap<Step, Undo>,
    revision: u64,
}

/// The settings that a step changed, `null` for those at their default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undo {
    pub before: BTreeMap<String, Value>,
    pub after: BTreeMap<String, Value>,
    /// The advice that was dismissed with it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dismissed: Vec<String>,
    #[serde(default)]
    pub at: i64,
}

fn judge(need: Need, check: &Check) -> State {
    if need == Need::Key {
        return if check.extent.what == NO_KEY {
            State::Open
        } else {
            State::Done
        };
    }
    match check.result {
        Outcome::Ok => State::Done,
        Outcome::Advice if check.dismissed || need != Need::Settled => State::Done,
        Outcome::Problem | Outcome::Warning | Outcome::Advice => State::Open,
        // Time alone does not undo a step; the check says how long ago it was.
        Outcome::NotChecked
            if need == Need::NoTrouble || [ELSEWHERE, EARLIER].contains(&&*check.extent.what) =>
        {
            State::Done
        }
        Outcome::NotChecked => State::Unknown,
    }
}

/// Whether the server has a name that a certificate and DNS records can be for.
fn is_named(report: &Report) -> bool {
    report.hostname.contains('.') && report.hostname.parse::<std::net::IpAddr>().is_err()
}

/// Where the server in `report` is on the way.
pub fn evaluate(local: &Local, report: &Report) -> Guide {
    // Not knowing, it was not put away: offering it once too often does no
    // harm, and the console asks others only when it is not offered.
    let noted = local.guide.clone().unwrap_or_default();
    let of = |id: &str| {
        // By domain, and not by which is worst, so that nothing moves about.
        let mut found = report
            .checks
            .iter()
            .filter(|check| check.id == id || check.id.split(':').next() == Some(id))
            .cloned()
            .collect::<Vec<_>>();
        found.sort_by(|a, b| a.id.cmp(&b.id));
        found
    };
    let no_domains = matches!(&local.domains, Ok(domains) if domains.is_empty());
    let steps = Step::ALL
        .into_iter()
        .map(|step| {
            let about = step.about();
            let gates = about
                .gates
                .iter()
                .flat_map(|(id, need)| of(id).into_iter().map(move |check| (*need, check)))
                .collect::<Vec<_>>();
            let states = gates
                .iter()
                .map(|(need, check)| judge(*need, check))
                .collect::<Vec<_>>();
            let waiting_for = match step {
                Step::Certificate if !is_named(report) => Some(Step::Name),
                Step::Dkim | Step::Dns | Step::Test if no_domains => Some(Step::Domain),
                _ => None,
            };
            // Without any check there is no telling, as when the domains
            // could not be read.
            let done = !states.is_empty() && states.iter().all(|it| *it == State::Done);
            let state = if waiting_for.is_none() && done {
                State::Done
            } else if noted.skipped.contains(&step) {
                State::Skipped
            } else if waiting_for.is_some() {
                State::Waiting
            } else if states.contains(&State::Open) {
                State::Open
            } else {
                State::Unknown
            };
            let first = |wanted: State| states.iter().position(|state| *state == wanted);
            let holding = first(State::Open)
                .or_else(|| first(State::Unknown))
                .map(|at| gates[at].1.clone());
            StepState {
                step,
                title: about.title,
                why: about.why,
                without: about.without,
                state,
                waiting_for: waiting_for.filter(|_| state != State::Done),
                holding,
                checks: gates.into_iter().map(|(_, check)| check).collect(),
                better: about.better.iter().flat_map(|id| of(id)).collect(),
                undo: noted.undo.get(&step).cloned(),
            }
        })
        .collect::<Vec<_>>();
    let settled = |step: &StepState| matches!(step.state, State::Done | State::Skipped);
    let finished = steps.iter().all(settled);
    let put_away = noted.put_away;
    let besides = report
        .checks
        .iter()
        .filter(|check| matches!(check.result, Outcome::Problem | Outcome::Warning))
        .filter(|check| check.id != "restart_pending")
        .filter(|check| {
            let mut shown = steps
                .iter()
                .flat_map(|it| it.checks.iter().chain(&it.better));
            !shown.any(|it| it.id == check.id)
        })
        .cloned()
        .collect();
    Guide {
        offered: !put_away && !finished,
        put_away,
        finished,
        next: steps
            .iter()
            .find(|step| !settled(step) && step.state != State::Waiting)
            .map(|step| step.step),
        restart: of("restart_pending").into_iter().next(),
        besides,
        revision: noted.revision,
        steps,
    }
}

// ---------------------------------------------------------------------------
// What is stored

fn skip_key(step: Step) -> String {
    format!("skip:{}", step.key())
}

fn undo_key(step: Step) -> String {
    format!("undo:{}", step.key())
}

/// What is in the database, without writing to it.
pub(super) fn noted(conn: &Connection) -> Result<Noted> {
    let mut noted = Noted {
        revision: crate::settings::revision(conn)?,
        ..Noted::default()
    };
    if !has_table(conn)? {
        // As it will be once the console has started, see [`start`].
        noted.put_away = in_use(conn)?;
        return Ok(noted);
    }
    let settings = crate::settings::load_all(conn)?;
    let mut statement = conn.prepare("SELECT key, value FROM setup_guide")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (key, value) = row?;
        match key.split_once(':') {
            None if key == PUT_AWAY => noted.put_away = true,
            Some(("skip", step)) => noted.skipped.extend(Step::of(step)),
            Some(("undo", step)) => {
                // Once somebody has changed them again, there is no going
                // back to before without undoing that as well.
                if let Some(step) = Step::of(step)
                    && let Ok(undo) = serde_json::from_str::<Undo>(&value)
                    && undo.applies(&settings)
                {
                    noted.undo.insert(step, undo);
                }
            }
            _ => {}
        }
    }
    Ok(noted)
}

impl Undo {
    fn applies(&self, settings: &BTreeMap<String, Value>) -> bool {
        !self.after.is_empty()
            && self
                .after
                .iter()
                .all(|(key, value)| settings.get(key).unwrap_or(&Value::Null) == value)
    }
}

fn has_table(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'setup_guide')",
        [],
        |row| row.get(0),
    )?)
}

fn put(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO setup_guide (key, value, at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, at = excluded.at",
        params![key, value, unix_now()],
    )?;
    Ok(())
}

/// Called when the console starts. The first time that is with a version that
/// has the guide, a server that is in use already gets it put away: it is
/// there for whoever looks for it, and nobody is sent through it.
pub fn start(db: &Path) -> Result<()> {
    let mut conn = crate::sqlite_pool::connection(db)?;
    make_table(&mut conn)
}

fn make_table(conn: &mut Connection) -> Result<()> {
    if has_table(conn)? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if has_table(&tx)? {
        return Ok(());
    }
    tx.execute_batch(SCHEMA)?;
    if in_use(&tx)? {
        put(&tx, PUT_AWAY, "in use before there was a guide")?;
    }
    tx.commit()?;
    Ok(())
}

/// Whether there is anything in the database that somebody set up. A server
/// that only passes mail on has routes and nothing else.
fn in_use(conn: &Connection) -> Result<bool> {
    for table in [
        "mailboxes",
        "aliases",
        "catchalls",
        "dkim_keys",
        "transport_routes",
    ] {
        let there: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )?;
        if there
            && conn
                .query_row(&format!("SELECT 1 FROM {table} LIMIT 1"), [], |_| Ok(()))
                .optional()?
                .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn open(db: &Path) -> Result<crate::sqlite_pool::SqliteConnection> {
    let mut conn = crate::sqlite_pool::connection(db)?;
    make_table(&mut conn)?;
    Ok(conn)
}

fn set(db: &Path, key: &str, on: bool) -> Result<()> {
    let mut conn = open(db)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if on {
        put(&tx, key, "")?;
    } else {
        tx.execute("DELETE FROM setup_guide WHERE key = ?1", [key])?;
    }
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Offer the guide no more, or again.
pub fn put_away(db: &Path, away: bool) -> Result<()> {
    set(db, PUT_AWAY, away)
}

/// Set `step` aside, or take it up again.
pub fn skip(db: &Path, step: Step, skipped: bool) -> Result<()> {
    set(db, &skip_key(step), skipped)
}

/// Why a change was not made.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Somebody changed the settings since they were looked at.
    Outdated,
    /// The settings do not allow it, for this reason.
    Invalid(String),
    /// It would not work as the server is now, for this reason.
    Unusable(String),
}

/// Change settings from `step`, if they still are at the `revision` that the
/// administrator has seen, and note the way back. `dismissed` is the advice
/// that is set aside with it. Not made either when a service could then not
/// have its addresses, on the server as it is in `local`.
pub fn change(
    local: &Local,
    step: Step,
    changes: &BTreeMap<String, Value>,
    dismissed: &[String],
    revision: u64,
) -> Result<std::result::Result<(), Refused>> {
    let mut conn = open(Path::new(&local.config.global.db_path))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if crate::settings::revision(&tx)? != revision {
        return Ok(Err(Refused::Outdated));
    }
    let was = local.config_with(&crate::settings::load_all(&tx)?)?;
    let before = values(&tx, changes.keys())?;
    if let Err(error) = crate::settings::update_in(&tx, changes) {
        return Ok(Err(Refused::Invalid(format!("{error:#}"))));
    }
    let is = local.config_with(&crate::settings::load_all(&tx)?)?;
    if let Some(why) = super::presets::conflict(&was.global, &is.global, &local.others_listening) {
        return Ok(Err(Refused::Unusable(why)));
    }
    let undo = Undo {
        after: values(&tx, changes.keys())?,
        before,
        dismissed: dismissed.to_vec(),
        at: unix_now(),
    };
    if undo.before != undo.after {
        put(&tx, &undo_key(step), &serde_json::to_string(&undo)?)?;
    }
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(Ok(()))
}

/// Set the settings that `step` changed last to what they were before, unless
/// somebody has changed any since the server was looked at in `local`, or the
/// addresses from then are taken by now.
pub fn undo(local: &Local, step: Step) -> Result<std::result::Result<Undo, Refused>> {
    let global = &local.config.global;
    let mut conn = open(Path::new(&global.db_path))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let seen = local.guide.as_ref().map(|noted| noted.revision);
    if seen != Ok(crate::settings::revision(&tx)?) {
        return Ok(Err(Refused::Outdated));
    }
    let stored: Option<String> = tx
        .query_row(
            "SELECT value FROM setup_guide WHERE key = ?1",
            [undo_key(step)],
            |row| row.get(0),
        )
        .optional()?;
    let undo = stored
        .map(|text| serde_json::from_str::<Undo>(&text))
        .transpose()
        .context("reading how the settings were")?;
    let settings = crate::settings::load_all(&tx)?;
    let Some(undo) = undo.filter(|undo| undo.applies(&settings)) else {
        return Ok(Err(Refused::Outdated));
    };
    if let Err(error) = crate::settings::update_in(&tx, &undo.before) {
        return Ok(Err(Refused::Invalid(format!("{error:#}"))));
    }
    let after = local.config_with(&crate::settings::load_all(&tx)?)?;
    if let Some(why) = super::presets::conflict(global, &after.global, &local.others_listening) {
        return Ok(Err(Refused::Unusable(why)));
    }
    tx.execute("DELETE FROM setup_guide WHERE key = ?1", [undo_key(step)])?;
    crate::activity::write_in(&tx)?;
    tx.commit()?;
    Ok(Ok(undo))
}

fn values<'a>(
    tx: &Transaction,
    keys: impl Iterator<Item = &'a String>,
) -> Result<BTreeMap<String, Value>> {
    let settings = crate::settings::load_all(tx)?;
    Ok(keys
        .map(|key| {
            let value = settings.get(key).cloned().unwrap_or(Value::Null);
            (key.clone(), value)
        })
        .collect())
}

/// `changes`, if `step` may make them.
pub fn allowed(step: Step, changes: &BTreeMap<String, Value>) -> Result<()> {
    if changes.is_empty() {
        bail!("there is nothing to change");
    }
    match changes
        .keys()
        .find(|key| !step.settings().contains(&key.as_str()))
    {
        Some(key) => bail!("{key} cannot be changed from this step"),
        None => Ok(()),
    }
}

/// The name of the server that `text` stands for, or what is wrong with it, in
/// words for somebody who has never named one.
pub fn server_name(text: &str) -> std::result::Result<String, String> {
    const EXAMPLE: &str = "such as mail.example.com";
    let text = text.trim();
    let name = text.strip_suffix('.').unwrap_or(text);
    let address = name.trim_start_matches('[').trim_end_matches(']');
    if name.is_empty() {
        return Err(format!("Enter a name, {EXAMPLE}."));
    }
    if address.parse::<std::net::IpAddr>().is_ok()
        || address.parse::<std::net::SocketAddr>().is_ok()
    {
        return Err(format!(
            "This is an address. Others need a name that leads to it, {EXAMPLE}."
        ));
    }
    if name.contains(['/', '\\', '?', '#']) {
        return Err(format!(
            "Enter only the name, {EXAMPLE}, without https:// or anything after it."
        ));
    }
    if name.contains('@') {
        return Err(format!(
            "This is a mail address. Enter a name for the server, {EXAMPLE}."
        ));
    }
    if name.contains(':') {
        return Err("Enter only the name, without a port.".to_string());
    }
    if name.contains(char::is_whitespace) {
        return Err("There is a space in the name.".to_string());
    }
    if name.contains('_') {
        return Err(
            "There is an underscore in the name. Only letters, digits and hyphens are allowed."
                .to_string(),
        );
    }
    if name.split('.').any(str::is_empty) {
        return Err("There is a dot too many in the name.".to_string());
    }
    if !name.contains('.') {
        return Err(format!(
            "Enter the full name with your domain at its end, {EXAMPLE}."
        ));
    }
    if name.len() > 253 || name.split('.').any(|part| part.len() > 63) {
        return Err(
            "The name is too long: 63 characters between two dots and 253 in all are allowed."
                .to_string(),
        );
    }
    crate::domain::canonicalize_domain(name).map_err(|_| {
        "This cannot be the name of a server. Only letters, digits and hyphens are allowed, and no part begins or ends with a hyphen.".to_string()
    })
}

/// The message of [`Step::Test`]. The addresses are those of accounts here and
/// elsewhere, and have been checked to be nothing more than that.
pub fn test_message(host: &str, from: &str, to: &str) -> String {
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: Test message from {host}\r\nDate: {}\r\nMessage-ID: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThis message was sent from the setup guide of the mail server {host}.\r\n\r\nIf it is in the spam folder, mark it as no spam. Answer it to see whether\r\nmail to {from} arrives too.\r\n",
        chrono::Utc::now().to_rfc2822(),
        crate::outbound::new_message_id(host),
    )
}
