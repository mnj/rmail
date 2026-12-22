#![allow(clippy::ptr_arg, clippy::type_complexity)]

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rmail_common::config::Config;
use rmail_common::db;
use rmail_queue_manager::spool::{self, Action, Entry, Filter, Outcome, Spool};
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
    /// Mail root directory (overrides RMAIL_MAIL_ROOT env)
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mail_root = cli
        .mail_root
        .or_else(|| std::env::var("RMAIL_MAIL_ROOT").ok())
        .unwrap_or_else(|| "./mail".to_string());
    let root = PathBuf::from(mail_root);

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
                println!("{}", serde_json::to_string(&event)?);
            }
        }
    }
    Ok(())
}

fn cmd_alias_add(_root: &PathBuf, address: &str, targets: &Vec<String>) -> Result<()> {
    // Use RMAIL_CONFIG or fall back to config/example.toml
    let cfg_path =
        std::env::var("RMAIL_CONFIG").unwrap_or_else(|_| "config/example.toml".to_string());
    let cfg = Config::load(&cfg_path)?;
    let dbp = cfg.global.db_path.to_string();
    let addr_lc = address.to_ascii_lowercase();
    let tgt_refs: Vec<&str> = targets.iter().map(|s| s.as_str()).collect();
    db::add_alias(&dbp, &addr_lc, &tgt_refs)?;
    println!("Added alias {} -> {:?}", address, targets);
    Ok(())
}

fn cmd_alias_remove(_root: &PathBuf, address: &str) -> Result<()> {
    let cfg_path =
        std::env::var("RMAIL_CONFIG").unwrap_or_else(|_| "config/example.toml".to_string());
    let cfg = Config::load(&cfg_path)?;
    let dbp = cfg.global.db_path.to_string();
    let addr_lc = address.to_ascii_lowercase();
    db::remove_alias(&dbp, &addr_lc)?;
    println!("Removed alias {}", address);
    Ok(())
}

fn cmd_alias_list(_root: &PathBuf) -> Result<()> {
    let cfg_path =
        std::env::var("RMAIL_CONFIG").unwrap_or_else(|_| "config/example.toml".to_string());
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
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "summary": {"queued": queued, "inflight": inflight, "sent": sent, "failed": failed},
                "spool": spool,
                "items": entries,
                "more": more,
            }))?
        );
        return Ok(());
    }

    println!(
        "Outbound queue root: {}",
        root.join("outbound").join("maildrop").display()
    );
    println!("summary: queued={queued}, inflight={inflight}, sent={sent}, failed={failed}");
    for entry in &entries {
        println!(
            "\n{}\n  {} -> {}  {}",
            entry.name,
            entry.sender.as_deref().unwrap_or("<>"),
            entry.recipient.as_deref().unwrap_or("?"),
            entry.subject.as_deref().unwrap_or("(no subject)"),
        );
        if let Some(control) = &entry.control {
            println!(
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
            );
            if let (Some(problem), Some(error)) = (&entry.problem, &control.last_error) {
                println!("  {problem} [{error}]");
            }
        }
    }
    if more {
        println!("\nThere are more; use --limit or a filter to see them.");
    }
    Ok(())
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
    println!("{}", header);
    println!("== Body (first {} lines) ==", body_lines);
    for (i, line) in body.lines().take(body_lines).enumerate() {
        println!("{:3}: {}", i + 1, line);
    }
    println!("\n== Control ==");
    match fs::read_to_string(rmail_common::outbound::control_path_for_eml(&eml)) {
        Ok(control) => println!("{control}"),
        Err(_) => println!("(none)"),
    }
    Ok(())
}

/// The spool and exact messages a command line selects.
fn resolve(root: &Path, target: &Target) -> Result<(Spool, Vec<String>)> {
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
        return Ok((spool.expect("set by the first name"), names));
    }
    if target.pattern.is_none() && filter.is_empty() {
        anyhow::bail!("say which messages: --name, --pattern, --sender, --recipient or --domain");
    }
    let spool = spool.context("add --spool queue, --spool failed or --spool sent")?;
    let selection = spool::select(root, spool, &filter)?;
    if !selection.complete {
        println!(
            "The spool is large; only its newest messages were looked at. Run this again for the rest."
        );
    }
    let mut names = selection.names;
    if let Some(pattern) = &target.pattern {
        names.retain(|name| matches_pattern(name, pattern));
    }
    Ok((spool, names))
}

fn cmd_change(root: &Path, target: &Target, action: Action) -> Result<()> {
    const SHOWN: usize = 10;
    let (spool, names) = resolve(root, target)?;
    if spool == Spool::Inflight {
        anyhow::bail!("messages that are being delivered cannot be changed");
    }
    if spool == Spool::Sent && action == Action::Retry && target.names.len() != 1 {
        anyhow::bail!("sent messages can only be sent again one at a time, with --name");
    }
    if names.is_empty() {
        println!("No matching messages in {}", spool.as_str());
        return Ok(());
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
    for chunk in names.chunks(spool::MAX_ACTION) {
        let outcome = spool::apply(root, spool, chunk, action)?;
        total.affected += outcome.affected;
        total.skipped.extend(outcome.skipped);
    }
    println!("{done}: {}", total.affected);
    for skipped in &total.skipped {
        println!("skipped {}: {}", skipped.name, skipped.reason);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
