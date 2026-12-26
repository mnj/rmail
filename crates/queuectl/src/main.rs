#![allow(clippy::ptr_arg, clippy::type_complexity)]

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rmail_common::activity::{self, entries};
use rmail_common::config::{Config, StoragePaths, default_config_path, default_mail_root};
use rmail_common::db;
use rmail_common::terminal::{printable, printable_json, printable_lines};
use rmail_queue_manager::history;
use rmail_queue_manager::spool::{self, Action, Entry, Filter, Outcome, Selection, Spool};
use serde_json::json;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use rmail_queuectl::watch;

/// rmail_queuectl: inspect and manage the on-disk outbound queue (queue/inflight/sent/failed)
#[derive(Parser)]
#[command(name = "rmail_queuectl")]
struct Cli {
    /// Mail root directory (defaults to RMAIL_MAIL_ROOT or the configured one)
    #[arg(long)]
    mail_root: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// List the messages in a spool, newest first (default: the queue)
    List {
        /// queue, inflight, failed or sent
        #[arg(long, default_value = "queue")]
        spool: String,
        #[command(flatten)]
        filter: FilterArgs,
        /// Most messages to show
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show headers/body preview for a queued message
    Show {
        /// message filename (with or without .eml)
        name: String,
        /// number of body lines to show
        #[arg(long)]
        lines: Option<usize>,
    },
    /// Try to deliver messages now, with the full time to try again. From
    /// `failed` they return to the queue; a message from `sent`, named with
    /// --name, is sent again
    Requeue {
        #[command(flatten)]
        target: Target,
    },
    /// Deliver queued messages before those of a lower priority
    Promote {
        #[command(flatten)]
        target: Target,
        /// priority value
        #[arg(long)]
        priority: i32,
    },
    /// Delete messages permanently
    Delete {
        #[command(flatten)]
        target: Target,
    },
    /// Manage alias mappings (requires configured DB)
    Alias {
        #[command(subcommand)]
        action: AliasAction,
    },
    /// Watch live inbound and outbound SMTP activity
    Watch {
        /// Print events as a stream instead of opening the full-screen interface
        #[arg(long)]
        plain: bool,
        /// Number of recent durable events to load at startup
        #[arg(long, default_value_t = 250)]
        history: usize,
    },
    /// Show the durable event history for a message ID
    Track {
        message_id: String,
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
}

#[derive(clap::Args, Default)]
struct FilterArgs {
    /// Only messages whose envelope sender contains this
    #[arg(long, default_value = "")]
    sender: String,
    /// Only messages whose recipient contains this
    #[arg(long, default_value = "")]
    recipient: String,
    /// Only messages to exactly this recipient domain
    #[arg(long, default_value = "")]
    domain: String,
}

impl FilterArgs {
    fn filter(&self) -> Filter {
        Filter::new(&self.sender, &self.recipient, &self.domain)
    }
}

/// The messages an action is about. Messages being delivered cannot be
/// changed.
#[derive(clap::Args, Default)]
struct Target {
    /// Message filename, with or without .eml (can be repeated)
    #[arg(short, long = "name", value_name = "NAME")]
    names: Vec<String>,
    /// The spool to look in: queue, failed or sent. Needed unless every
    /// message is named
    #[arg(long)]
    spool: Option<String>,
    /// Messages whose whole filename matches, with `*` for any characters
    #[arg(short, long)]
    pattern: Option<String>,
    #[command(flatten)]
    filter: FilterArgs,
    /// Do not ask for confirmation
    #[arg(short = 'y', long)]
    yes: bool,
}

#[derive(Subcommand)]
enum AliasAction {
    /// Add an alias mapping: address -> target1 target2 ...
    Add {
        /// address to alias (e.g., user@example.com)
        address: String,
        /// one or more target addresses
        targets: Vec<String>,
    },
    /// Remove an alias mapping for address
    Remove { address: String },
    /// List all aliases
    List {},
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // It may name files that somebody else has made.
            eprintln!("Error: {}", printable_lines(&format!("{error:?}")));
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    // Before root becomes the owner of the data.
    activity::always_act_as(activity::Actor::system_user());
    let root = PathBuf::from(cli.mail_root.map_or_else(default_mail_root, Ok)?);
    // Aliases are in the database, everything else is in the spool.
    let database = match &cli.command {
        Some(Commands::Alias { .. }) => Some(StoragePaths::read(&default_config_path())?.db_path),
        _ => None,
    };
    if rmail_common::privileges::become_data_owner(
        database.is_none().then_some(root.as_path()),
        database.as_deref().map(Path::new),
    )? {
        activity::copy_to_system_log();
    }

    match cli.command {
        None => cmd_list(&root, Spool::Queue, &Filter::default(), 50, false)?,
        Some(Commands::List {
            spool,
            filter,
            limit,
            json,
        }) => cmd_list(&root, Spool::parse(&spool)?, &filter.filter(), limit, json)?,
        Some(Commands::Show { name, lines }) => cmd_show(&root, &name, lines.unwrap_or(20))?,
        Some(Commands::Requeue { target }) => cmd_change(&root, &target, Action::Retry)?,
        Some(Commands::Promote { target, priority }) => {
            cmd_change(&root, &target, Action::Promote { priority })?
        }
        Some(Commands::Delete { target }) => cmd_change(&root, &target, Action::Delete)?,
        Some(Commands::Alias { action }) => match action {
            AliasAction::Add { address, targets } => cmd_alias_add(&root, &address, &targets)?,
            AliasAction::Remove { address } => cmd_alias_remove(&root, &address)?,
            AliasAction::List {} => cmd_alias_list(&root)?,
        },
        #[cfg(unix)]
        Some(Commands::Watch { plain, history }) => watch::run(&root, plain, history)?,
        #[cfg(not(unix))]
        Some(Commands::Watch { .. }) => anyhow::bail!("watch requires Unix-domain sockets"),
        Some(Commands::Track { message_id, limit }) => {
            for event in rmail_common::tracking::recent_events(&root, limit, Some(&message_id))? {
                println!("{}", printable_json(&serde_json::to_string(&event)?));
            }
        }
    }
    Ok(())
}

fn cmd_alias_add(_root: &PathBuf, address: &str, targets: &Vec<String>) -> Result<()> {
    let cfg_path = default_config_path();
    let cfg = Config::load(&cfg_path)?;
    let dbp = cfg.global.db_path.to_string();
    let tgt_refs: Vec<&str> = targets.iter().map(|s| s.as_str()).collect();
    activity::change(Path::new(&dbp), entries::alias(address, false), || {
        db::add_alias(&dbp, address, &tgt_refs)
    })?;
    println!("Added alias {} -> {:?}", address, targets);
    Ok(())
}

fn cmd_alias_remove(_root: &PathBuf, address: &str) -> Result<()> {
    let cfg_path = default_config_path();
    let cfg = Config::load(&cfg_path)?;
    let dbp = cfg.global.db_path.to_string();
    activity::change(Path::new(&dbp), entries::alias(address, true), || {
        db::remove_alias(&dbp, address)
    })?;
    println!("Removed alias {}", address);
    Ok(())
}

fn cmd_alias_list(_root: &PathBuf) -> Result<()> {
    let cfg_path = default_config_path();
    let cfg = Config::load(&cfg_path)?;
    let dbp = cfg.global.db_path.to_string();
    let aliases = db::list_aliases(&dbp)?;
    for (addr, targets) in aliases {
        println!("{} -> {}", addr, targets.join(", "));
    }
    Ok(())
}

fn ensure_ext(name: &str) -> String {
    if name.ends_with(".eml") {
        name.to_string()
    } else {
        format!("{}.eml", name)
    }
}

fn find_message(root: &Path, name: &str) -> Result<Spool> {
    let fname = ensure_ext(name);
    if !spool::valid_name(&fname) {
        anyhow::bail!("invalid message name {name:?}");
    }
    [Spool::Queue, Spool::Inflight, Spool::Failed, Spool::Sent]
        .into_iter()
        .find(|spool| spool.dir(root).join(&fname).is_file())
        .with_context(|| format!("message {name} not found"))
}

/// Whether the whole of `name` matches `pattern`, where `*` stands for any
/// characters. Nothing is implied: `17` does not match `1712.eml`.
fn matches_pattern(name: &str, pattern: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts = parts.collect::<Vec<_>>();
    let Some(last) = parts.pop() else {
        // No `*`: the name itself, with or without its extension.
        return rest.is_empty() || rest == ".eml";
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn confirm(prompt: &str, auto_yes: bool) -> Result<bool> {
    if auto_yes {
        return Ok(true);
    }
    if !io::stdin().is_terminal() {
        anyhow::bail!("not changing anything without confirmation; pass --yes");
    }
    print!("{} [y/N]: ", prompt);
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
}

fn count_messages(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_name().to_str().is_some_and(spool::valid_name))
                .count()
        })
        .unwrap_or(0)
}

fn local_time(at: i64) -> Option<String> {
    let at = chrono::DateTime::from_timestamp(at, 0)?.with_timezone(&chrono::Local);
    Some(at.format("%Y-%m-%d %H:%M").to_string())
}

fn cmd_list(root: &Path, spool: Spool, filter: &Filter, limit: usize, as_json: bool) -> Result<()> {
    let count = |spool: Spool| count_messages(&spool.dir(root));
    let (queued, inflight, sent, failed) = (
        count(Spool::Queue),
        count(Spool::Inflight),
        count(Spool::Sent),
        count(Spool::Failed),
    );
    // Without the server's configuration the list just does not say when a
    // message is given up.
    let policy = std::env::var("RMAIL_CONFIG")
        .ok()
        .and_then(|path| Config::load(path).ok())
        .map(|config| config.outbound);
    // Follow the pages up to `limit`.
    let mut entries: Vec<Entry> = Vec::new();
    let mut before = None;
    let more = loop {
        let page = spool::list(
            root,
            spool,
            filter,
            before.as_deref(),
            limit.saturating_sub(entries.len()),
            policy.as_ref(),
        )?;
        entries.extend(page.entries);
        before = page.next;
        if before.is_none() || entries.len() >= limit {
            break before.is_some();
        }
    };

    if as_json {
        let json = serde_json::to_string_pretty(&json!({
            "summary": {"queued": queued, "inflight": inflight, "sent": sent, "failed": failed},
            "spool": spool,
            "items": entries,
            "more": more,
        }))?;
        println!("{}", printable_json(&json));
        return Ok(());
    }

    println!(
        "Outbound queue root: {}",
        root.join("outbound").join("maildrop").display()
    );
    println!("summary: queued={queued}, inflight={inflight}, sent={sent}, failed={failed}");
    for entry in &entries {
        println!();
        for line in describe(entry) {
            println!("{line}");
        }
    }
    if more {
        println!("\nThere are more; use --limit or a filter to see them.");
    }
    Ok(())
}

/// A message in the list, line by line. Most of it was written by whoever
/// sent the message or refused it, so it is made safe to print.
fn describe(entry: &Entry) -> Vec<String> {
    let mut lines = vec![
        entry.name.clone(),
        format!(
            "  {} -> {}  {}",
            entry.sender.as_deref().unwrap_or("<>"),
            entry.recipient.as_deref().unwrap_or("?"),
            entry.subject.as_deref().unwrap_or("(no subject)"),
        ),
    ];
    if let Some(control) = &entry.control {
        lines.push(format!(
            "  attempts={} priority={} next_try={}{}",
            control.attempts,
            control.priority,
            control
                .next_try
                .and_then(local_time)
                .unwrap_or_else(|| "now".to_string()),
            entry
                .gives_up_at
                .and_then(local_time)
                .map_or_else(String::new, |at| format!(" gives_up={at}")),
        ));
        if let (Some(problem), Some(error)) = (&entry.problem, &control.last_error) {
            lines.push(format!("  {problem} [{error}]"));
        }
    }
    lines.iter().map(|line| printable(line)).collect()
}

fn cmd_show(root: &Path, name: &str, body_lines: usize) -> Result<()> {
    let spool = find_message(root, name)?;
    let eml = spool.dir(root).join(ensure_ext(name));
    let data = fs::read(&eml)?;
    let s = String::from_utf8_lossy(&data);
    // split headers/body
    let split = if let Some(pos) = s.find("\r\n\r\n") {
        pos + 4
    } else if let Some(pos) = s.find("\n\n") {
        pos + 2
    } else {
        0
    };
    let header = &s[..split];
    let body = &s[split..];
    println!("Message: {}\n", eml.display());
    println!("== Headers ==");
    for line in header.lines() {
        println!("{}", printable(line));
    }
    println!("== Body (first {} lines) ==", body_lines);
    for (i, line) in body.lines().take(body_lines).enumerate() {
        println!("{:3}: {}", i + 1, printable(line));
    }
    println!("\n== Control ==");
    match fs::read_to_string(rmail_common::outbound::control_path_for_eml(&eml)) {
        Ok(control) => println!("{}", printable_json(&control)),
        Err(_) => println!("(none)"),
    }
    Ok(())
}

/// The spool and exact messages a command line selects.
fn resolve(root: &Path, target: &Target) -> Result<(Spool, Selection)> {
    let filter = target.filter.filter();
    let mut spool = target.spool.as_deref().map(Spool::parse).transpose()?;
    if !target.names.is_empty() {
        if target.pattern.is_some() || !filter.is_empty() {
            anyhow::bail!("give either names, or a pattern and filters");
        }
        for name in &target.names {
            let found = find_message(root, name)?;
            if *spool.get_or_insert(found) != found {
                anyhow::bail!("{name} is in {}", found.as_str());
            }
        }
        let names = target.names.iter().map(|name| ensure_ext(name)).collect();
        let selection = Selection {
            names,
            ..Selection::default()
        };
        return Ok((spool.expect("set by the first name"), selection));
    }
    if target.pattern.is_none() && filter.is_empty() {
        anyhow::bail!("say which messages: --name, --pattern, --sender, --recipient or --domain");
    }
    let spool = spool.context("add --spool queue, --spool failed or --spool sent")?;
    let selection = spool::select_all(root, spool, &filter, |name| {
        target
            .pattern
            .as_deref()
            .is_none_or(|pattern| matches_pattern(name, pattern))
    })?;
    Ok((spool, selection))
}

/// Change the messages a command line selects. An error, and so a non-zero
/// exit status, when any of them could not be changed or none was; a script
/// that empties a spool must not take that for success.
/// The database that goes with `root`, where the configuration says so.
fn accounts_database(root: &Path) -> Option<PathBuf> {
    let paths = StoragePaths::read(&default_config_path()).ok()?;
    let db = PathBuf::from(paths.db_path);
    (Path::new(&paths.mail_root) == root && db.is_file()).then_some(db)
}

fn cmd_change(root: &Path, target: &Target, action: Action) -> Result<()> {
    const SHOWN: usize = 10;
    let (spool, selection) = resolve(root, target)?;
    let names = selection.names;
    if spool == Spool::Inflight {
        anyhow::bail!("messages that are being delivered cannot be changed");
    }
    if spool == Spool::Sent && action == Action::Retry && target.names.len() != 1 {
        anyhow::bail!("sent messages can only be sent again one at a time, with --name");
    }
    let all_looked_at = match selection.unreadable {
        0 => Ok(()),
        count => Err(anyhow::anyhow!(
            "{count} messages in {} could not be opened, so were not looked at",
            spool.as_str()
        )),
    };
    if names.is_empty() {
        println!("No matching messages in {}", spool.as_str());
        return all_looked_at;
    }
    let (verb, done) = match (action, spool) {
        (Action::Retry, Spool::Sent) => ("Send again", "Queued again"),
        (Action::Retry, _) => ("Retry", "Requeued"),
        (Action::Promote { .. }, _) => ("Deliver first", "Promoted"),
        (Action::Delete, _) => ("Permanently delete", "Deleted"),
    };
    let count = match names.len() {
        1 => "1 message".to_string(),
        count => format!("{count} messages"),
    };
    for name in names.iter().take(SHOWN) {
        println!("  {name}");
    }
    if names.len() > SHOWN {
        println!("  ... and {} more", names.len() - SHOWN);
    }
    if !confirm(
        &format!("{verb} {count} from {}?", spool.as_str()),
        target.yes,
    )? {
        println!("aborted");
        return Ok(());
    }
    let mut total = Outcome::default();
    let mut stopped = Ok(());
    let mut events = Vec::new();
    let db = accounts_database(root);
    if db.is_none() {
        eprintln!("Note: without this server's configuration, Activity will not have this.");
    }
    for chunk in names.chunks(spool::MAX_ACTION) {
        let applied = match &db {
            Some(db) => history::apply_recorded(db, root, spool, chunk, action),
            None => history::apply(root, spool, chunk, action),
        };
        match applied {
            Ok(done) => {
                total.affected += done.outcome.affected;
                total.skipped.extend(done.outcome.skipped);
                events.extend(done.events);
            }
            Err(error) => {
                stopped = Err(error);
                break;
            }
        }
    }
    println!("{done}: {}", total.affected);
    for skipped in &total.skipped {
        println!("skipped {}: {}", skipped.name, printable(&skipped.reason));
    }
    if let Err(error) = rmail_common::tracking::record(root, events) {
        eprintln!(
            "Warning: this was done, but the history of the messages does not say so: {error:#}"
        );
    }
    stopped?;
    // Of messages picked by a filter, some being delivered meanwhile is normal.
    let missed = total
        .skipped
        .iter()
        .filter(|skipped| skipped.failed || !target.names.is_empty())
        .count();
    if missed > 0 {
        anyhow::bail!("not changed: {missed}");
    }
    if total.affected == 0 {
        anyhow::bail!("nothing was changed");
    }
    all_looked_at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setup_check_prints_commands_that_exist() {
        let commands = rmail_common::test_support::PRINTED_COMMANDS
            .iter()
            .filter(|command| command.starts_with("rmail_queuectl "))
            .collect::<Vec<_>>();
        assert!(!commands.is_empty());
        for command in commands {
            match Cli::try_parse_from(command.split(' ')).map(|cli| cli.command) {
                Ok(Some(Commands::List { spool, .. })) => {
                    Spool::parse(&spool).unwrap();
                }
                Ok(_) => panic!("{command} is not a list"),
                Err(error) => panic!("{command}: {error}"),
            }
        }
    }

    #[test]
    fn patterns_match_whole_names() {
        for (pattern, matches) in [
            ("1712.9.eml", true),
            ("1712.9", true),
            ("1712*", true),
            ("*.eml", true),
            ("17*9*", true),
            ("*", true),
            ("1712", false),
            ("712*", false),
            ("*.9", false),
            ("", false),
            ("17*17*", false),
        ] {
            assert_eq!(matches_pattern("1712.9.eml", pattern), matches, "{pattern}");
        }
        // Overlapping ends do not count twice.
        assert!(!matches_pattern("ab.eml", "ab.e*b.eml"));
    }

    fn put(root: &Path, spool: Spool, name: &str) {
        let dir = spool.dir(root);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(name),
            b"X-RMail-Envelope-To: bob@far.test\r\n\r\nSubject: x\r\n\r\n",
        )
        .unwrap();
    }

    #[test]
    fn bulk_actions_reach_the_oldest_messages_of_a_large_spool() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        put(root, Spool::Failed, "1-old.eml");
        put(root, Spool::Failed, "1-older.eml");
        // More than one request of the console looks at.
        let dir = Spool::Failed.dir(root);
        for n in 0..10_001 {
            fs::write(dir.join(format!("2{n:05}.eml")), b"").unwrap();
        }
        let by_domain = Target {
            spool: Some("failed".into()),
            filter: FilterArgs {
                domain: "far.test".into(),
                ..FilterArgs::default()
            },
            yes: true,
            ..Target::default()
        };
        let (_, selection) = resolve(root, &by_domain).unwrap();
        assert_eq!(selection.names, ["1-older.eml", "1-old.eml"]);
        let by_pattern = Target {
            spool: Some("failed".into()),
            pattern: Some("1-old.*".into()),
            yes: true,
            ..Target::default()
        };
        cmd_change(root, &by_pattern, Action::Delete).unwrap();
        cmd_change(root, &by_domain, Action::Delete).unwrap();
        assert_eq!(count_messages(&dir), 10_001);
        // Nothing left to do is no failure.
        cmd_change(root, &by_domain, Action::Delete).unwrap();
    }

    #[test]
    fn a_change_that_did_not_happen_is_an_error() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        put(root, Spool::Failed, "1.eml");
        // The queue cannot be written to: a file is in its place.
        fs::create_dir_all(Spool::Queue.dir(root).parent().unwrap()).unwrap();
        fs::write(Spool::Queue.dir(root), b"").unwrap();
        let named = Target {
            names: vec!["1".into()],
            yes: true,
            ..Target::default()
        };
        let matching = Target {
            spool: Some("failed".into()),
            pattern: Some("*".into()),
            yes: true,
            ..Target::default()
        };
        for target in [&named, &matching] {
            let error = cmd_change(root, target, Action::Retry).unwrap_err();
            assert_eq!(error.to_string(), "not changed: 1");
        }
        assert_eq!(count_messages(&Spool::Failed.dir(root)), 1);
        cmd_change(root, &named, Action::Delete).unwrap();
    }

    #[test]
    fn what_a_remote_server_answered_is_shown_without_its_escapes() {
        let td = tempfile::tempdir().unwrap();
        put(td.path(), Spool::Failed, "1.eml");
        let mut control = rmail_common::outbound::QueueControl::new(0);
        control.last_error = Some("550 \u{1b}]0;owned\u{7}\u{9b}2J\r\nno".into());
        fs::write(
            Spool::Failed.dir(td.path()).join("1.eml.json"),
            serde_json::to_vec(&control).unwrap(),
        )
        .unwrap();
        let page =
            spool::list(td.path(), Spool::Failed, &Filter::default(), None, 1, None).unwrap();
        let shown = describe(&page.entries[0]);
        assert!(shown.last().unwrap().contains("550  ]0;owned  2J  no"));
        assert!(!shown.concat().contains(char::is_control));
    }

    #[test]
    fn a_pattern_stays_in_its_spool_and_never_reaches_messages_in_flight() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        for spool in [Spool::Queue, Spool::Inflight, Spool::Failed, Spool::Sent] {
            put(root, spool, &format!("17-{}.eml", spool.as_str()));
        }
        let bulk = |spool: Option<&str>, pattern: Option<&str>| Target {
            spool: spool.map(str::to_string),
            pattern: pattern.map(str::to_string),
            yes: true,
            ..Target::default()
        };
        // Mail that was delivered is never sent again in bulk.
        assert!(cmd_change(root, &bulk(Some("sent"), Some("17*")), Action::Retry).is_err());
        // Every spool at once, or everything in one, has to be asked for.
        assert!(cmd_change(root, &bulk(None, Some("17*")), Action::Retry).is_err());
        assert!(cmd_change(root, &bulk(Some("failed"), None), Action::Delete).is_err());
        assert!(cmd_change(root, &bulk(Some("inflight"), Some("*")), Action::Delete).is_err());

        cmd_change(root, &bulk(Some("failed"), Some("17*")), Action::Delete).unwrap();
        for (spool, left) in [
            (Spool::Queue, 1),
            (Spool::Inflight, 1),
            (Spool::Failed, 0),
            (Spool::Sent, 1),
        ] {
            assert_eq!(count_messages(&spool.dir(root)), left, "{spool:?}");
        }

        let named = |name: &str| Target {
            names: vec![name.to_string()],
            yes: true,
            ..Target::default()
        };
        assert!(cmd_change(root, &named("17-inflight"), Action::Retry).is_err());
        assert!(cmd_change(root, &named("17"), Action::Retry).is_err());
        cmd_change(root, &named("17-sent"), Action::Retry).unwrap();
        assert_eq!(count_messages(&Spool::Queue.dir(root)), 2);
        assert_eq!(count_messages(&Spool::Sent.dir(root)), 0);
    }
}
