//! `rmail_ctl alerts`: what is broken now, and whether messages about it
//! arrive. The console finds that out; see `rmail_common::alerts`.

use std::fmt::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use rmail_common::activity::{self, entries};
use rmail_common::alerts::{self, Level, Sent, Status};
use rmail_common::config::Config;
use rmail_common::terminal::{printable, printable_json};

use crate::doctor::{print, time, wrap};

#[derive(clap::Subcommand)]
pub enum AlertsAction {
    /// Show the alerts that are open, as the console last saw them
    ///
    /// Exit status: 0 when there are none, 1 when all are warnings, 2 when
    /// there is a problem, 3 when that is not known, as while the console
    /// (rmail_web) does not run.
    List {
        /// Print them as JSON, for monitoring
        #[arg(long)]
        json: bool,
    },
    /// Send a test message to every address and the webhook in the settings
    ///
    /// Exit status: 0 when all were sent, 1 when one was not, 3 when there
    /// was nobody to send to.
    Test,
}

pub async fn run(action: AlertsAction, config_path: &str) -> Result<u8> {
    let config = Config::load(config_path)?;
    let now = chrono::Utc::now().timestamp();
    let (text, status) = match action {
        AlertsAction::List { json } => {
            let status = alerts::status(Path::new(&config.global.db_path))?;
            let text = if json {
                let json = serde_json::to_string_pretty(&status)?;
                format!("{}\n", printable_json(&json))
            } else {
                render(&status, config.alerts.enabled, now)
            };
            (text, status.exit_code(now))
        }
        AlertsAction::Test => {
            rmail_common::dkim::use_database(&config.global.db_path);
            let sent = alerts::test(&config, now).await;
            let db = Path::new(&config.global.db_path);
            let sent = activity::change(db, entries::alert_test(), || {
                sent.inspect(|sent| entries::note_alerts(sent))
            })?;
            // It would end before the history of messages has it.
            rmail_common::tracking::finish_notes(Duration::from_secs(5));
            tested(&sent)
        }
    };
    print(&mut std::io::stdout().lock(), &text)?;
    Ok(status)
}

fn render(status: &Status, enabled: bool, now: i64) -> String {
    let mut out = String::new();
    if !status.is_current(now) {
        out.push_str(&match status.looked_at {
            Some(at) => wrap(
                &format!(
                    "The console last looked at {}, so this may no longer be true. It has to run for alerts: sudo rmail_ctl service start --unit web",
                    time(at)
                ),
                0,
            ),
            None => wrap(
                "The console has not looked yet. It does so a minute after it is started, and then every five minutes.",
                0,
            ),
        });
    }
    for open in &status.open {
        let level = match open.level {
            Level::Problem => "problem",
            Level::Warning => "warning",
        };
        let _ = writeln!(
            out,
            "\n  * {}  [{}], {level} since {}",
            printable(&open.title),
            printable(&open.key),
            time(open.since)
        );
        out.push_str(&wrap(&printable(&open.detail), 4));
    }
    if status.open.is_empty() && status.is_current(now) {
        out.push_str("No alerts.\n");
    }
    if !enabled {
        out.push('\n');
        out.push_str(&wrap(
            "Nobody is sent a message about these. To change that, open Alerts in the console.",
            0,
        ));
    }
    out.trim_start_matches('\n').to_string()
}

fn tested(sent: &[Sent]) -> (String, u8) {
    let mut out = String::new();
    for sent in sent {
        let recipient = printable(&sent.recipient);
        let _ = match (&sent.error, &sent.tracking_id) {
            (Some(error), _) => writeln!(out, "{recipient}: not sent, {}", printable(error)),
            // Another server may still turn it down.
            (None, Some(id)) => writeln!(
                out,
                "{recipient}: queued. What becomes of it: sudo rmail_ctl messages show {id}"
            ),
            (None, None) => writeln!(out, "{recipient}: arrived"),
        };
    }
    let failed = sent.iter().any(|sent| sent.error.is_some());
    (out, u8::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Arguments {
        #[command(subcommand)]
        action: AlertsAction,
    }

    fn server() -> (tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let (root, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
        std::fs::write(
            &config,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db:?}\n"),
        )
        .unwrap();
        rmail_common::db::init_db(&db).unwrap();
        rmail_common::db::add_mailbox(&db, "admin@example.com", None, None, None).unwrap();
        let config = config.to_string_lossy().into_owned();
        (dir, config, db.to_string_lossy().into_owned())
    }

    async fn command(line: &[&str], config: &str) -> Result<u8> {
        let action = Arguments::try_parse_from([&["alerts"], line].concat())?.action;
        run(action, config).await
    }

    #[tokio::test]
    async fn the_exit_status_says_whether_it_is_known_and_whether_it_was_sent() {
        let (_dir, config, db) = server();
        assert_eq!(command(&["list"], &config).await.unwrap(), 3);
        assert_eq!(command(&["list", "--json"], &config).await.unwrap(), 3);
        // Nobody to send to.
        assert!(command(&["test"], &config).await.is_err());
        let to = |address: &str| {
            let change = ("alerts.email".to_string(), serde_json::json!([address]));
            let mut conn = rmail_common::settings::open(&db).unwrap();
            rmail_common::settings::update(&mut conn, &[change].into()).unwrap();
        };
        to("admin@example.com");
        assert_eq!(command(&["test"], &config).await.unwrap(), 0);
        to("nobody@example.com");
        assert_eq!(command(&["test"], &config).await.unwrap(), 1);
    }

    #[test]
    fn what_is_shown_cannot_steer_the_terminal() {
        let status = Status {
            looked_at: Some(1_800_000_000),
            open: vec![alerts::Open {
                key: "queue".into(),
                title: "Outgoing \u{1b}[2J mail".into(),
                detail: "It said \u{9b}31m no.".into(),
                level: Level::Warning,
                since: 1_800_000_000,
                told: true,
            }],
            messages: Vec::new(),
        };
        let text = render(&status, false, 1_800_000_000);
        assert!(!text.contains(['\u{1b}', '\u{9b}']));
        assert!(text.contains("[queue], warning since"));
        assert!(text.contains("Nobody is sent a message"));
        let text = render(&status, true, 1_800_100_000);
        assert!(text.starts_with("The console last looked at"), "{text}");
    }
}
