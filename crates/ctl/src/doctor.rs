//! `rmail_ctl doctor`: the security and setup check on a terminal.
//!
//! What is checked and how it is judged is in `rmail_common::checkup`, which
//! the admin console shows too. This only asks and prints.

use std::fmt::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rmail_common::checkup::guide::{self, Guide, State};
use rmail_common::checkup::{self, Check, Fix, Local, Options, Outcome, Report};
use rmail_common::config::StoragePaths;
use rmail_common::dnscheck::{Dns, SystemDns};
use rmail_common::shell;
use rmail_common::terminal::{printable, printable_json};

/// The exit status when the check itself could not be made.
pub const COULD_NOT_RUN: u8 = 3;
const WIDTH: usize = 80;

#[derive(clap::Args)]
pub struct DoctorArgs {
    /// Print the report as JSON, for monitoring
    #[arg(long)]
    json: bool,
    /// Only check this domain
    #[arg(long, value_name = "DOMAIN")]
    domain: Option<String>,
    /// Leave out what needs the network: DNS, trying the ports, scanners
    #[arg(long)]
    no_network: bool,
    /// Do not show the advice ID any more; problems and warnings stay
    #[arg(long, value_name = "ID", conflicts_with_all = ["restore", "domain", "json"])]
    dismiss: Option<String>,
    /// Show the dismissed advice ID again
    #[arg(long, value_name = "ID", conflicts_with_all = ["domain", "json", "no_network"])]
    restore: Option<String>,
}

pub async fn run(args: DoctorArgs, config_path: &str) -> Result<u8> {
    let (text, status) = answer(&SystemDns, args, config_path).await?;
    print(&mut std::io::stdout().lock(), &text)?;
    Ok(status)
}

/// Whoever reads the report may stop early, as `head` does. That says nothing
/// about the server, so the status stays that of the report.
pub(crate) fn print(out: &mut impl std::io::Write, text: &str) -> Result<()> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(error).context("printing the report")
        }
        _ => Ok(()),
    }
}

/// What to print, and the exit status.
async fn answer(dns: &impl Dns, args: DoctorArgs, config_path: &str) -> Result<(String, u8)> {
    let db = StoragePaths::read(config_path)?.db_path;
    if let Some(id) = &args.restore {
        if !checkup::restore(Path::new(&db), id)? {
            bail!("{id} is not dismissed");
        }
        return Ok((format!("{} is shown again\n", printable(id)), 0));
    }
    let path = config_path.to_string();
    let local = tokio::task::spawn_blocking(move || Local::gather(&path))
        .await
        .context("reading the server's state")??;
    let domain = args
        .domain
        .as_deref()
        .map(|domain| hosted(&local, domain))
        .transpose()?;
    let options = Options {
        domain: domain.clone(),
    };
    let probes = if args.no_network {
        None
    } else {
        Some(checkup::probe(dns, &local, &options).await)
    };
    let mut report = checkup::evaluate(&local, probes.as_ref());
    if let Some(id) = &args.dismiss {
        checkup::dismiss(Path::new(&db), report.dismissible(id)?)?;
        return Ok((format!("{} is dismissed.{}\n", printable(id), again(id)), 0));
    }
    if let Some(domain) = &domain {
        report = report.for_domain(domain);
    }
    let text = if args.json {
        let json = serde_json::to_string_pretty(&report)?;
        format!("{}\n", printable_json(&json))
    } else {
        let mut text = render(&report);
        if domain.is_none() {
            text.push_str(&next_step(&guide::evaluate(&local, &report)));
        }
        text
    };
    Ok((text, report.exit_code()))
}

/// How to have a dismissed check back.
fn again(id: &str) -> String {
    shell::command(
        " To see it again: sudo rmail_ctl doctor --restore {}",
        &[id],
    )
    .unwrap_or_default()
}

/// `domain` as it is stored, if this server handles its mail.
fn hosted(local: &Local, domain: &str) -> Result<String> {
    let domain = rmail_common::domain::canonicalize_domain(domain.trim())?;
    let domains = local
        .domains
        .as_ref()
        .map_err(|error| anyhow::anyhow!("the list of domains could not be read: {error}"))?;
    if !domains.iter().any(|hosted| hosted.name == domain) {
        bail!("this server handles no mail for {domain}");
    }
    Ok(domain)
}

pub(crate) fn time(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|at| {
            at.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

/// The report for people, the worst first.
fn render(report: &Report) -> String {
    let mut out = format!(
        "Security and setup check of {}, rMail {}, {}\n",
        printable(&report.hostname),
        report.version,
        time(report.checked_at)
    );
    for (outcome, heading) in [
        (Outcome::Problem, "PROBLEMS"),
        (Outcome::Warning, "WARNINGS"),
        (Outcome::Advice, "ADVICE"),
        (Outcome::NotChecked, "NOT CHECKED"),
    ] {
        section(&mut out, heading, report, |check| {
            check.result == outcome && !check.dismissed
        });
    }
    for (heading, dismissed) in [("OK", false), ("DISMISSED", true)] {
        let checks = report
            .checks
            .iter()
            .filter(|check| {
                check.dismissed == dismissed && (dismissed || check.result == Outcome::Ok)
            })
            .collect::<Vec<_>>();
        if checks.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{heading} ({})", checks.len());
        for check in checks {
            let _ = writeln!(out, "  - {}", check.title);
            if dismissed {
                let _ = writeln!(out, "     {}", again(&check.id));
            }
        }
    }
    let _ = writeln!(out, "\n{}", conclusion(report));
    out
}

fn section(out: &mut String, heading: &str, report: &Report, wanted: impl Fn(&Check) -> bool) {
    let checks = report
        .checks
        .iter()
        .filter(|check| wanted(check))
        .collect::<Vec<_>>();
    if checks.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{heading} ({})", checks.len());
    if heading == "ADVICE" {
        out.push_str(&wrap(
            "Works as it is. To dismiss one: sudo rmail_ctl doctor --dismiss ID",
            2,
        ));
    }
    for check in checks {
        let _ = writeln!(out, "\n  * {}  [{}]", check.title, check.id);
        out.push_str(&wrap(&check.detail, 4));
        if let Some(fix) = &check.fix {
            out.push_str(&wrap(&format!("What to do: {}", fix.text), 4));
            if let Some(place) = place(fix) {
                out.push_str(&wrap(&format!("In the console: {place}"), 4));
            }
            for command in &fix.commands {
                // On one line whatever its length, to be copied.
                let _ = writeln!(out, "      {command}");
            }
        }
    }
}

/// Where the console has it, by the names shown there.
fn place(fix: &Fix) -> Option<String> {
    let page = match fix.page? {
        "accounts" => "Mailboxes",
        "routing" => "Routing",
        "domains" => "Domains & DNS",
        "delivery" => "Delivery",
        "settings" => "Settings",
        "certificates" => "Certificates",
        "alerts" => "Alerts",
        "backups" => "Backups",
        "system" => "System",
        "setup" => "Set up",
        other => other,
    };
    let setting = fix
        .setting
        .and_then(rmail_common::settings::spec_for)
        .map(|spec| format!(", \"{}\"", spec.label))
        .unwrap_or_default();
    Some(format!("{page}{setting}"))
}

fn conclusion(report: &Report) -> String {
    let summary = &report.summary;
    let count = |count: usize, one: &str, many: &str| {
        format!("{count} {}", if count == 1 { one } else { many })
    };
    if summary.problems + summary.warnings + summary.advice == 0 {
        return format!(
            "Nothing to do: {} fine, {} not checked.",
            summary.ok, summary.not_checked
        );
    }
    format!(
        "{}, {}, {} of advice, {} fine, {} not checked.",
        count(summary.problems, "problem", "problems"),
        count(summary.warnings, "warning", "warnings"),
        count(summary.advice, "piece", "pieces"),
        summary.ok,
        summary.not_checked
    )
}

/// Where to go on with a server that is still being set up: the same steps as
/// in the console, one at a time. Nothing once they are done, or on a server
/// that nobody wants to be shown them for.
fn next_step(guide: &Guide) -> String {
    let next = guide
        .next
        .filter(|_| guide.offered)
        .and_then(|next| guide.steps.iter().find(|step| step.step == next));
    let Some(step) = next else {
        return String::new();
    };
    let settled = |state| matches!(state, State::Done | State::Skipped);
    let done = guide.steps.iter().filter(|it| settled(it.state)).count();
    let mut out = format!(
        "\nNEXT STEP: {} ({done} of {} done)\n",
        step.title,
        guide.steps.len()
    );
    out.push_str(&wrap(&format!("{} {}", step.why, step.without), 2));
    if let Some(check) = &step.holding {
        out.push_str(&wrap(&format!("{}: {}", check.title, check.detail), 2));
        if let Some(fix) = &check.fix {
            out.push_str(&wrap(&format!("What to do: {}", fix.text), 2));
            for command in &fix.commands {
                let _ = writeln!(out, "      {command}");
            }
        }
    }
    let later = guide
        .steps
        .iter()
        .filter(|it| !settled(it.state) && it.step != step.step)
        .map(|it| it.title)
        .collect::<Vec<_>>();
    if !later.is_empty() {
        out.push_str(&wrap(&format!("After that: {}.", later.join("; ")), 2));
    }
    out.push_str(&wrap(
        "The console does most of this for you, under \"Set up\". To see the next step here, run this again.",
        2,
    ));
    out
}

/// `text` in lines of at most [`WIDTH`], each indented. A longer word, such
/// as a key to publish, stays whole.
pub(crate) fn wrap(text: &str, indent: usize) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && indent + line.chars().count() + 1 + word.chars().count() > WIDTH {
            let _ = writeln!(out, "{:indent$}{line}", "");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        let _ = writeln!(out, "{:indent$}{line}", "");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use rmail_common::test_support::{Zone, but_free_space};

    #[derive(Parser)]
    struct Arguments {
        #[command(flatten)]
        args: DoctorArgs,
    }

    /// Takes a little and then has no reader any more, as `| head` leaves it.
    struct Closing(usize, std::io::ErrorKind);

    impl std::io::Write for Closing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(self.1.into());
            }
            let taken = bytes.len().min(self.0);
            self.0 -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_reader_that_stops_early_is_no_error() {
        use std::io::ErrorKind;
        let text = "a line\n".repeat(100);
        for room in [0, 10, 10_000] {
            print(&mut Closing(room, ErrorKind::BrokenPipe), &text).unwrap();
        }
        // A full disk is one: the report is not all there.
        print(&mut Closing(10, ErrorKind::StorageFull), &text).unwrap_err();
    }

    fn args(line: &[&str]) -> DoctorArgs {
        Arguments::try_parse_from([&["doctor"], line].concat())
            .unwrap()
            .args
    }

    /// A server with one account, none of whose services run.
    fn server() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let (root, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            &config,
            format!("[global]\nmail_root = {root:?}\ndb_path = {db:?}\n"),
        )
        .unwrap();
        let closed = serde_json::json!(["127.0.0.1:1"]);
        let changes = [
            ("global.hostname", serde_json::json!("mail.example.com")),
            ("global.listeners.smtp", closed.clone()),
            ("global.listeners.imap", closed.clone()),
            ("global.listeners.admin", closed.clone()),
            ("global.listeners.webmail", closed),
        ]
        .map(|(key, value)| (key.to_string(), value))
        .into();
        rmail_common::db::init_db(&db).unwrap();
        let mut conn = rmail_common::settings::open(&db).unwrap();
        rmail_common::settings::update(&mut conn, &changes).unwrap();
        rmail_common::db::add_mailbox(&db, "alice@example.com", None, None, None).unwrap();
        (dir, config.to_string_lossy().into_owned())
    }

    fn zone() -> Zone {
        Zone::of("mail.example.com", "93.184.215.14")
    }

    /// The console answers with a serialized [`Report`] as well (see its own
    /// test), so both say the same.
    #[tokio::test]
    async fn json_is_the_report_itself() {
        let (_dir, config) = server();
        let (text, status) = answer(&zone(), args(&["--json"]), &config).await.unwrap();
        let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let local = Local::gather(&config).unwrap();
        let probes = checkup::probe(&zone(), &local, &Options::default()).await;
        let report = checkup::evaluate(&local, Some(&probes));
        assert_eq!(
            but_free_space(printed["checks"].clone()),
            but_free_space(serde_json::to_value(&report.checks).unwrap())
        );
        assert_eq!(status, report.exit_code());
        assert_eq!(status, 2);
    }

    #[tokio::test]
    async fn people_get_the_worst_first_and_what_to_do() {
        let (_dir, config) = server();
        let (text, _) = answer(&zone(), args(&[]), &config).await.unwrap();
        let at = |part: &str| {
            text.find(part)
                .unwrap_or_else(|| panic!("no {part}: {text}"))
        };
        assert!(at("PROBLEMS (") < at("WARNINGS ("));
        assert!(at("WARNINGS (") < at("ADVICE ("));
        assert!(at("ADVICE (") < at("NOT CHECKED ("));
        assert!(at("NOT CHECKED (") < at("\nOK ("));
        assert!(text.contains("[mx:example.com]"));
        assert!(text.contains("In the console: Certificates"));
        assert!(text.contains("\n      sudo rmail_ctl acme issue\n"));
        // Commands and records to copy are never broken up.
        for line in text.lines().filter(|line| line.starts_with("    ")) {
            assert!(
                line.chars().count() <= WIDTH || line.starts_with("      "),
                "{line}"
            );
        }
    }

    /// The next step comes last, where it is seen, until the guide is put
    /// away, and never on a server that was in use before there was one.
    #[tokio::test]
    async fn a_new_server_is_told_the_next_step() {
        let (dir, config) = server();
        let db = dir.path().join("rmail.db");
        let run = async |line: &[&str]| answer(&zone(), args(line), &config).await.unwrap().0;
        assert!(!run(&[]).await.contains("NEXT STEP"));

        guide::put_away(&db, false).unwrap();
        let text = run(&[]).await;
        let (_, next) = text.split_once("\nNEXT STEP: ").unwrap();
        assert!(
            next.starts_with("Protect your sign-in (0 of 10 done)"),
            "{next}"
        );
        assert!(
            next.contains("\n      sudo rmail_ctl setup-code\n"),
            "{next}"
        );
        assert!(next.contains("After that: Name the server; "), "{next}");

        guide::skip(&db, guide::Step::TwoFactor, true).unwrap();
        let text = run(&["--no-network"]).await;
        assert!(
            text.contains("\nNEXT STEP: Name the server (1 of 10 done)"),
            "{text}"
        );
        // What is read by programs, or about one domain, stays what it was.
        assert!(
            !run(&["--domain", "example.com"])
                .await
                .contains("NEXT STEP")
        );
        serde_json::from_str::<serde_json::Value>(&run(&["--json"]).await).unwrap();

        guide::put_away(&db, true).unwrap();
        assert!(!run(&[]).await.contains("NEXT STEP"));
    }

    #[tokio::test]
    async fn one_domain_or_no_network() {
        let (_dir, config) = server();
        let domain = args(&["--domain", "Example.COM", "--json"]);
        let (text, _) = answer(&zone(), domain, &config).await.unwrap();
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        let checks = report["checks"].as_array().unwrap();
        assert!(!checks.is_empty());
        for check in checks {
            assert!(check["id"].as_str().unwrap().ends_with(":example.com"));
        }
        let unknown = args(&["--domain", "elsewhere.example"]);
        answer(&zone(), unknown, &config).await.unwrap_err();

        let offline = args(&["--no-network", "--json"]);
        let mut silent = zone();
        silent.silent = true;
        let (text, _) = answer(&silent, offline, &config).await.unwrap();
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(report["looked_up_at"].is_null());
    }

    #[tokio::test]
    async fn advice_is_dismissed_and_shown_again() {
        let (_dir, config) = server();
        let run = async |line: &[&str]| answer(&zone(), args(line), &config).await;
        run(&["--dismiss", "sending_limits"]).await.unwrap();
        let (text, _) = run(&["--no-network"]).await.unwrap();
        assert!(text.contains("DISMISSED (1)"));
        assert!(text.contains("doctor --restore sending_limits"));
        for id in ["certificate", "nonsense"] {
            run(&["--dismiss", id, "--no-network"]).await.unwrap_err();
        }
        run(&["--restore", "sending_limits"]).await.unwrap();
        run(&["--restore", "sending_limits"]).await.unwrap_err();
        let (text, _) = run(&["--no-network"]).await.unwrap();
        assert!(!text.contains("DISMISSED"));
    }

    #[tokio::test]
    async fn a_server_that_cannot_be_read_is_an_error() {
        let (dir, config) = server();
        answer(&zone(), args(&[]), "/nonexistent.toml")
            .await
            .unwrap_err();
        let db = dir.path().join("rmail.db");
        std::fs::rename(&db, dir.path().join("moved")).unwrap();
        answer(&zone(), args(&[]), &config).await.unwrap_err();
        assert!(!db.exists());
    }
}
