//! `rmail_ctl activity`: who changed what on this server, and when.

use std::fmt::Write;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Local, NaiveTime};
use rmail_common::activity::{self, Filter, Kind, MAX_PAGE, Page, Stored};
use rmail_common::terminal::{printable, printable_json};

use crate::messages::{END_OF_DAY, parse_time};

#[derive(clap::Args)]
pub struct Wanted {
    /// Only what this administrator or system user did
    #[arg(long, value_name = "NAME")]
    who: Option<String>,
    /// Only one kind: sign_in, administrator, mailbox, address, domain,
    /// setting, message, backup or service
    #[arg(long)]
    kind: Option<String>,
    /// Only about this address or setting
    #[arg(long, value_name = "ADDRESS")]
    object: Option<String>,
    /// Only about this domain and the addresses in it
    #[arg(long)]
    domain: Option<String>,
    /// Only entries with all of these words
    #[arg(long, value_name = "WORDS")]
    search: Option<String>,
    /// Not before: 2026-12-01, "2026-12-01 14:30", or a time ago like 90m, 6h
    /// or 3d
    #[arg(long, value_name = "TIME")]
    since: Option<String>,
    /// Not after, given like --since; a date includes that day
    #[arg(long, value_name = "TIME")]
    until: Option<String>,
    /// At most 500
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Go on where the last page ended, with the number printed there
    #[arg(long, value_name = "NUMBER")]
    before: Option<i64>,
    /// Print JSON
    #[arg(long)]
    json: bool,
}

pub fn run(db: &Path, wanted: Wanted) -> Result<()> {
    let page = find(db, &wanted, Local::now())?;
    let text = if wanted.json {
        format!(
            "{}\n",
            printable_json(&serde_json::to_string_pretty(&page)?)
        )
    } else {
        tell(&page)
    };
    crate::doctor::print(&mut std::io::stdout().lock(), &text)
}

fn find(db: &Path, wanted: &Wanted, now: DateTime<Local>) -> Result<Page> {
    let kind = match &wanted.kind {
        Some(kind) => Some(Kind::parse(kind).with_context(|| {
            let known: Vec<_> = Kind::ALL.iter().map(|kind| kind.as_str()).collect();
            format!("there is no kind {kind:?}; use {}", known.join(", "))
        })?),
        None => None,
    };
    let seconds = |text: &Option<String>, time: NaiveTime| {
        text.as_ref()
            .map(|text| parse_time(text, now, time).map(|ms| ms.div_euclid(1000)))
            .transpose()
    };
    let filter = Filter {
        who: wanted.who.clone(),
        kind,
        object: wanted.object.clone(),
        domain: wanted.domain.clone(),
        text: wanted.search.clone(),
        from: seconds(&wanted.since, NaiveTime::MIN)?,
        to: seconds(&wanted.until, END_OF_DAY)?,
    };
    activity::list(db, &filter, wanted.before, wanted.limit.min(MAX_PAGE))
}

fn time(at: i64) -> String {
    DateTime::from_timestamp(at, 0).map_or_else(
        || "?".to_string(),
        |at| {
            at.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        },
    )
}

fn tell(page: &Page) -> String {
    if page.entries.is_empty() {
        return "Nothing is recorded that fits.\n".to_string();
    }
    let mut out = String::new();
    for entry in &page.entries {
        tell_one(&mut out, entry);
    }
    if let Some(next) = page.next {
        let _ = writeln!(out, "\nThere is more: add --before {next}");
    }
    out
}

/// Names and addresses in here were typed by somebody, among them by people
/// who only tried to sign in.
fn tell_one(out: &mut String, entry: &Stored) {
    let who = match entry.who.as_str() {
        "" => "somebody",
        who => who,
    };
    let result = match entry.result.as_str() {
        "failed" => ", without success",
        "partly" => ", but not all of it worked",
        _ => "",
    };
    let line = format!("{}  {who}: {}{result}", time(entry.at), entry.summary);
    let _ = writeln!(out, "{}", printable(&line));
    let mut from = vec![
        match entry.via.as_str() {
            "console" => "in the console",
            "script" => "by a script",
            _ => "on the command line",
        }
        .to_string(),
    ];
    from.extend(entry.address.as_ref().map(|it| format!("from {it}")));
    from.extend(entry.note.clone());
    if entry.times > 1 {
        let last = entry.last_at.map(time).unwrap_or_default();
        from.push(format!("{} times, the last at {last}", entry.times));
    }
    let mut more = vec![from.join(", ")];
    more.extend(entry.reason.as_ref().map(|it| format!("Why: {it}")));
    more.extend(entry.details.iter().map(|detail| {
        let name = &detail.name;
        match (&detail.before, &detail.after) {
            (Some(before), Some(after)) => format!("{name}: {before} -> {after}"),
            (None, Some(text)) => format!("{name}: {text}"),
            (Some(before), None) => format!("{name}: was {before}"),
            (None, None) => name.clone(),
        }
    }));
    for line in more {
        let _ = writeln!(out, "    {}", printable(&line));
    }
}

/// Delete what is too old or too much. The console does it as well, and may
/// not run on this server.
pub fn prune(db: &Path) {
    if let Err(error) = activity::prune(db) {
        eprintln!(
            "Warning: old entries under Activity were not deleted: {}",
            printable(&format!("{error:#}"))
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;
    use rmail_common::activity::{Actor, Via, act_as, entries};

    use super::*;
    use crate::{Cli, start_with};

    struct Server {
        dir: tempfile::TempDir,
        db: PathBuf,
        config: String,
    }

    fn server() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let (db, root) = (dir.path().join("rmail.db"), dir.path().join("mail"));
        let config = dir.path().join("config.toml");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            &config,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db:?}\n"),
        )
        .unwrap();
        rmail_common::db::init_db(&db).unwrap();
        let config = config.to_str().unwrap().to_string();
        Server { dir, db, config }
    }

    impl Server {
        fn path(&self, name: &str) -> String {
            self.dir.path().join(name).to_str().unwrap().to_string()
        }

        fn entries(&self) -> Vec<Stored> {
            activity::list(&self.db, &Filter::default(), None, MAX_PAGE)
                .unwrap()
                .entries
        }

        /// Run a command as `ann`, and return what it recorded, oldest first.
        fn run(&self, words: &[&str]) -> (Result<u8>, Vec<Stored>) {
            let last = self.entries().first().map_or(0, |entry| entry.id);
            let config = ["--config", &self.config];
            let words = ["rmail_ctl"].iter().chain(words).chain(&config);
            let command = Cli::try_parse_from(words)
                .unwrap_or_else(|error| panic!("{error}"))
                .command;
            let actor = Actor::new("ann", Via::CommandLine, None);
            let _acting = act_as(actor.clone());
            let result = start_with(command, actor);
            let mut entries = self.entries();
            entries.retain(|entry| entry.id > last);
            entries.reverse();
            (result, entries)
        }
    }

    /// Each command with the action and the result of its last entry.
    /// `changes_something` makes sure that a new command is thought about.
    #[test]
    fn every_change_on_the_command_line_is_recorded() {
        const SECRET: &str = "correct horse battery";
        let server = server();
        let (backup, all) = (server.path("ann.tar.zst"), server.path("all.tar.zst"));
        let nightly = server.path("nightly");
        std::fs::create_dir(&nightly).unwrap();
        let (ann, bob, domain) = ("ann@example.com", "bob@example.com", "example.com");
        let hook = format!("https://example.com/{SECRET}");
        let done: &[(&[&str], &str)] = &[
            (&["init-db"], "database.init"),
            (
                &["add-mailbox", ann, "--password", SECRET, "--quota-mib", "5"],
                "mailbox.create",
            ),
            (&["add-mailbox", bob, "--no-password"], "mailbox.create"),
            (
                &["set-password", ann, "--password", SECRET],
                "mailbox.password",
            ),
            (&["set-quota", ann, "0"], "mailbox.quota"),
            (
                &["settings", "set", "alerts.webhook_url", &hook],
                "setting.change",
            ),
            (
                &["settings", "unset", "alerts.webhook_url"],
                "setting.change",
            ),
            (
                &[
                    "transport",
                    "relay",
                    "example.net",
                    "relay.example.net:587",
                    "--user",
                    "u",
                    "--password",
                    SECRET,
                ],
                "route.change",
            ),
            (&["transport", "remove", "example.net"], "route.change"),
            (
                &["transport", "reject", "example.net", "550 5.1.2 No"],
                "route.change",
            ),
            (&["share", "set", ann, "INBOX", bob, "lr"], "mailbox.share"),
            (
                &["share", "set", ann, "INBOX", bob, "none"],
                "mailbox.share",
            ),
            (&["two-factor", "require", domain], "domain.two_factor"),
            (&["two-factor", "allow", domain], "domain.two_factor"),
            (
                &["retention", "set", domain, "--trash-days", "3"],
                "domain.retention",
            ),
            (&["retention", "clear", domain], "domain.retention"),
            (&["hold", "on", bob], "mailbox.legal_hold"),
            (&["hold", "off", bob], "mailbox.legal_hold"),
            (&["journal", "set", domain, ann], "domain.journal"),
            (&["journal", "set", domain, "none"], "domain.journal"),
            (&["resource", "set", bob, "room"], "mailbox.resource"),
            (&["resource", "approver", bob, ann], "mailbox.approver"),
            (&["directory", "enable", domain], "domain.directory"),
            (&["directory", "disable", domain], "domain.directory"),
            (
                &["directory", "free-busy", domain, "on"],
                "domain.free_busy",
            ),
            (
                &["dkim", "add", domain, "s1", "--algorithm", "ed25519"],
                "domain.dkim_key",
            ),
            (&["dkim", "remove", domain, "s1"], "domain.dkim_key"),
            (&["search-reindex", "--all"], "mailbox.search_index"),
            (
                &["backup", "create", &backup, "--account", ann],
                "backup.create",
            ),
            (&["backup", "create", &all], "backup.create"),
            (&["backup", "rotate", &nightly], "backup.create"),
            (
                &["backup", "restore", &backup, "--force"],
                "backup.restore_mailbox",
            ),
            (
                &["backup", "restore", &all, "--account", ann, "--force"],
                "backup.restore_mailbox",
            ),
            (
                &["admin-password", "--user", "root", "--password", SECRET],
                "administrator.password",
            ),
            (&["delete-mailbox", bob, "--yes"], "mailbox.delete"),
            (&["delete-domain", domain, "--yes"], "domain.delete"),
        ];
        for (words, action) in done {
            let (result, entries) = server.run(words);
            result.unwrap_or_else(|error| panic!("{words:?}: {error:?}"));
            // A domain comes before the mailboxes that go with it.
            let entry = entries.iter().rfind(|entry| entry.action == *action);
            let last = entry.unwrap_or_else(|| panic!("{words:?}: {entries:#?}"));
            assert_eq!(last.result, "done", "{words:?}");
            assert_eq!((&*last.who, &*last.via), ("ann", "command_line"));
            assert!(entries.iter().all(|it| it.action != "other"));
        }
        // The mailbox that went with the domain is not left out.
        let entries = server.entries();
        let gone = entries.iter().find(|it| it.object.as_deref() == Some(ann));
        assert_eq!(
            gone.unwrap().summary,
            format!("Deleted the mailbox {ann}, with its domain")
        );
        assert!(!format!("{entries:?}").contains(SECRET));

        let failed: &[(&[&str], &str)] = &[
            (&["dkim", "set-arc", domain, "s1"], "domain.arc_key"),
            (&["feedback", "delete", "1"], "complaint.delete"),
            (&["alerts", "test"], "alert.test"),
            (&["transport", "remove", "example.org"], "route.change"),
            (
                &["settings", "set", "outbound.sent_retention_days", SECRET],
                "setting.change",
            ),
        ];
        for (words, action) in failed {
            let (result, entries) = server.run(words);
            assert!(result.is_err(), "{words:?}");
            let last = entries.last().unwrap_or_else(|| panic!("{words:?}"));
            assert_eq!(
                (&*last.action, &*last.result),
                (*action, "failed"),
                "{words:?}"
            );
        }
        assert!(!format!("{:?}", server.entries()).contains(SECRET));

        // Looking changes nothing, nor does what is so already.
        let looks: &[&[&str]] = &[
            &["list"],
            &["settings", "list"],
            &["transport", "list"],
            &["two-factor", "reset-admin"],
            &["retention", "run"],
            &["send-dmarc-reports"],
            &["acme", "renew"],
            &["activity", "--limit", "1"],
        ];
        for words in looks {
            let (result, entries) = server.run(words);
            result.unwrap_or_else(|error| panic!("{words:?}: {error:?}"));
            assert!(entries.is_empty(), "{words:?}: {entries:#?}");
        }
    }

    #[test]
    fn a_restored_server_knows_that_it_was() {
        let server = server();
        let file = server.path("all.tar.zst");
        server
            .run(&["add-mailbox", "ann@example.com", "--no-password"])
            .0
            .unwrap();
        server.run(&["backup", "create", &file]).0.unwrap();
        server
            .run(&["delete-mailbox", "ann@example.com", "--yes"])
            .0
            .unwrap();
        let (result, _) = server.run(&["backup", "restore", &file, "--force"]);
        result.unwrap();
        let entries = server.entries();
        assert_eq!(entries[0].action, "backup.restore_server");
        assert!(
            entries[0]
                .details
                .iter()
                .any(|it| it.name == "What was there is in")
        );
        // The rest is as old as the backup.
        assert!(entries.iter().all(|it| it.action != "mailbox.delete"));
    }

    #[test]
    fn entries_are_found_and_cannot_steer_the_terminal() {
        let server = server();
        let actor = Actor::new("ann", Via::Script, Some("192.0.2.7".parse().unwrap()));
        {
            let _acting = act_as(actor);
            let entry = entries::mailbox_delete("eve\u{1b}[2J@example.com");
            activity::record(&server.db, entry);
            activity::record(&server.db, entries::domain_retention("example.org"));
        }
        let find = |words: &[&str]| {
            let words = ["rmail_ctl", "activity"].iter().chain(words);
            match Cli::try_parse_from(words).unwrap().command {
                crate::Commands::Activity { wanted, .. } => find(&server.db, &wanted, Local::now()),
                _ => unreachable!(),
            }
        };
        let page = find(&["--domain", "example.com", "--since", "1h"]).unwrap();
        let text = tell(&page);
        assert!(text.contains("ann: Deleted the mailbox eve"), "{text}");
        assert!(text.contains("    by a script, from 192.0.2.7\n"), "{text}");
        assert!(!text.contains('\u{1b}'));
        assert_eq!(find(&["--kind", "domain"]).unwrap().entries.len(), 1);
        assert_eq!(find(&["--until", "1h"]).unwrap().entries.len(), 0);
        let page = find(&["--limit", "1"]).unwrap();
        assert!(tell(&page).ends_with(&format!("add --before {}\n", page.next.unwrap())));
        let wrong = find(&["--kind", "nonsense"]).unwrap_err().to_string();
        assert!(wrong.contains("use sign_in, administrator"), "{wrong}");
        assert!(find(&["--since", "soon"]).is_err());
    }

    /// Root has another process record what it did to the services.
    #[test]
    fn what_was_done_to_services_is_recorded() {
        let server = server();
        let _acting = act_as(Actor::new("root", Via::CommandLine, None));
        entries::services_done(&server.db, "restart", "rmail_web.service", None);
        entries::services_done(
            &server.db,
            "stop",
            "rmail_web.service",
            Some("no such unit"),
        );
        // Where there is no server, there is nothing to record it in.
        let none = server.dir.path().join("none.db");
        entries::services_done(&none, "restart", "rmail_web.service", None);
        assert!(!none.exists());
        let told: Vec<_> = server
            .entries()
            .iter()
            .map(|it| it.summary.clone())
            .collect();
        assert_eq!(
            told,
            [
                "Tried to stop the services rmail_web.service",
                "Restarted the services rmail_web.service"
            ]
        );
    }
}
