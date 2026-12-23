//! `rmail_ctl messages`: what happened to a message.

use std::path::Path;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone};
use clap::Subcommand;
use rmail_common::message_trace::{
    self, Coverage, Found, History, Level, Outcome, Recipient, Role, Search, Summary,
};
use rmail_common::terminal::{printable, printable_json};

#[derive(Subcommand)]
pub enum Action {
    /// List messages, latest first
    ///
    /// TEXT is a whole address or how it starts, a domain, a Message-ID, a
    /// tracking ID or the name of a queue file. Without it all messages are
    /// listed.
    Search {
        text: Option<String>,
        /// Whose address or domain TEXT is: any, sender or recipient
        #[arg(long, default_value = "any")]
        role: String,
        /// Only messages with this outcome for a recipient: delivered, junk,
        /// waiting, refused, deferred, bounced, held, discarded, forwarded,
        /// cancelled, unfinished or unknown
        #[arg(long)]
        outcome: Option<String>,
        /// Not before: 2026-12-01, "2026-12-01 14:30", or a time ago like
        /// 90m, 6h or 3d
        #[arg(long)]
        since: Option<String>,
        /// Not after, given like --since; a date includes that day
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Go on where the last page ended, with the value printed there
        #[arg(long)]
        after: Option<String>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the history of one message
    Show {
        /// Tracking ID, name of the queue file, or Message-ID
        id: String,
        /// Show the SMTP commands and replies too
        #[arg(long)]
        events: bool,
        /// Print JSON, which always has the commands and replies
        #[arg(long)]
        json: bool,
    },
}

pub fn run(mail_root: &Path, action: Action) -> Result<()> {
    match action {
        Action::Search {
            text,
            role,
            outcome,
            since,
            until,
            limit,
            after,
            json,
        } => {
            let now = Local::now();
            let search = Search {
                text: text.unwrap_or_default(),
                role: Role::parse(&role)?,
                outcome: outcome.as_deref().map(Outcome::parse).transpose()?,
                from_ms: since
                    .map(|since| parse_time(&since, now, NaiveTime::MIN))
                    .transpose()?,
                to_ms: until
                    .map(|until| parse_time(&until, now, END_OF_DAY))
                    .transpose()?,
                after,
                limit,
            };
            let found = message_trace::search(mail_root, &search)?;
            if json {
                println!("{}", printable_json(&serde_json::to_string_pretty(&found)?));
            } else {
                print!("{}", list(&found, &message_trace::coverage(mail_root)?));
            }
        }
        Action::Show { id, events, json } => {
            let history = message_trace::history(mail_root, &id)?
                .context("nothing is recorded under this ID")?;
            if json {
                println!(
                    "{}",
                    printable_json(&serde_json::to_string_pretty(&history)?)
                );
            } else {
                print!("{}", tell(&history, events)?);
            }
        }
    }
    Ok(())
}

const END_OF_DAY: NaiveTime = match NaiveTime::from_hms_milli_opt(23, 59, 59, 999) {
    Some(time) => time,
    None => NaiveTime::MIN,
};

/// A moment in Unix milliseconds; a date alone means `time` on that day.
fn parse_time(text: &str, now: DateTime<Local>, time: NaiveTime) -> Result<i64> {
    let text = text.trim();
    if let Some(unit) = text.chars().last().filter(|unit| "mhdw".contains(*unit))
        && let Ok(count) = text[..text.len() - 1].parse::<u32>()
    {
        let minutes = match unit {
            'm' => 1,
            'h' => 60,
            'd' => 24 * 60,
            _ => 7 * 24 * 60,
        };
        return Ok(now.timestamp_millis() - i64::from(count) * minutes * 60_000);
    }
    if let Ok(moment) = DateTime::parse_from_rfc3339(text) {
        return Ok(moment.timestamp_millis());
    }
    let local = if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        date.and_time(time)
    } else if let Ok(moment) = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M") {
        moment
    } else {
        bail!("cannot read the time {text:?}; use 2026-12-01, \"2026-12-01 14:30\", 90m, 6h or 3d");
    };
    // Of the two in the hour a clock is set back, the first.
    let moment = Local.from_local_datetime(&local).earliest();
    Ok(moment
        .with_context(|| format!("the clock never showed {text}"))?
        .timestamp_millis())
}

fn time(at_ms: i64) -> String {
    Local.timestamp_millis_opt(at_ms).single().map_or_else(
        || "?".to_string(),
        |at| at.format("%Y-%m-%d %H:%M:%S").to_string(),
    )
}

fn sender(message: &Summary) -> String {
    match message.sender.as_deref() {
        None => "(unknown sender)".to_string(),
        Some("") => "(no sender: a report)".to_string(),
        Some(sender) => printable(sender),
    }
}

/// The state for one recipient, with the reason and the next step.
fn state(recipient: &Recipient) -> String {
    let mut line = if recipient.address.is_empty() {
        String::new()
    } else {
        format!("{}: ", printable(&recipient.address))
    };
    line += &printable(&recipient.state);
    if let Some(reason) = &recipient.reason {
        line += &format!(" ({})", printable(reason));
    }
    if let Some(due) = recipient.due_at {
        let what = if recipient.outcome == Outcome::Held {
            "planned for"
        } else {
            "next try"
        };
        line += &format!("; {what} {}", time(due.saturating_mul(1000)));
    }
    line
}

fn list(found: &Found, coverage: &Coverage) -> String {
    let mut out = String::new();
    for message in &found.messages {
        out += &format!(
            "{}  {}  from {}\n",
            time(message.at_ms),
            printable(&message.id),
            sender(message)
        );
        for recipient in &message.recipients {
            out += &format!("    {}\n", state(recipient));
        }
        let more = message.recipient_count - message.recipients.len();
        if more > 0 {
            out += &format!("    and {more} more\n");
        }
    }
    if found.messages.is_empty() {
        out += "No messages found.\n";
    }
    if found.too_many_addresses {
        out += "More addresses start like this; type more of the one you want.\n";
    }
    if let Some(next) = &found.next {
        out += &format!("There are more: repeat the search with --after {next}\n");
    }
    if let Some(note) = gap(coverage) {
        out += &format!("{note}\n");
    }
    out
}

/// What the search could not look at.
fn gap(coverage: &Coverage) -> Option<String> {
    let oldest = coverage.oldest_ms?;
    match coverage.searchable_since_ms {
        None => Some(
            "The mail service has not been restarted since the update, so new messages are not listed yet."
                .to_string(),
        ),
        Some(since) if oldest < since => Some(format!(
            "Messages from before {} are only found by their ID: rmail_ctl messages show <ID>",
            time(since)
        )),
        Some(_) => None,
    }
}

fn tell(history: &History, events: bool) -> Result<String> {
    let mut out = format!("Message {}\n", printable(&history.id));
    match &history.message {
        Some(message) => {
            out += &format!("From       {}\n", sender(message));
            if let Some(id) = &message.header_id {
                out += &format!("Message-ID <{}>\n", printable(id));
            }
            out += "\nNow\n";
            for recipient in &message.recipients {
                out += &format!("  {}\n", state(recipient));
                if let Some(queued) = &recipient.queued {
                    out += &format!(
                        "    in the queue: rmail_queuectl show {}\n",
                        printable(&queued.name)
                    );
                }
            }
        }
        None => {
            out +=
                "Recorded by an earlier version, which did not note the sender and recipients.\n";
        }
    }
    out += "\nWhat happened\n";
    for step in &history.steps {
        let mark = match step.level {
            Level::Info => ' ',
            Level::Good => '+',
            Level::Warning => '!',
            Level::Bad => 'x',
        };
        out += &format!("{mark} {}  {}\n", time(step.at_ms), printable(&step.text));
        if let Some(detail) = &step.detail {
            out += &format!("                       {}\n", printable(detail));
        }
        if let Some(due) = step.due_at {
            out += &format!(
                "                       until {}\n",
                time(due.saturating_mul(1000))
            );
        }
    }
    if history.omitted_events > 0 {
        out += &format!(
            "  {} events in the middle are left out.\n",
            history.omitted_events
        );
    }
    if !history.related.is_empty() {
        out += "\nRelated messages\n";
        for related in &history.related {
            let relation = match related.relation {
                "source" => "led to this one",
                "result" => "came of this one",
                _ => "has the same Message-ID",
            };
            out += &format!(
                "  {}  {}  from {} ({relation})\n",
                time(related.message.at_ms),
                printable(&related.message.id),
                sender(&related.message),
            );
        }
    }
    if events {
        out += "\nCommands and replies\n";
        for event in &history.events {
            out += &format!("{}\n", printable_json(&serde_json::to_string(event)?));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use rmail_common::message_trace::Facts;
    use rmail_common::tracking::{TrackingEvent, TrackingHub, record};

    use super::*;

    #[test]
    fn times_are_read_as_people_write_them() {
        let now = Local.with_ymd_and_hms(2026, 12, 24, 12, 0, 0).unwrap();
        let read = |text: &str| parse_time(text, now, END_OF_DAY);
        let hour = 3_600_000;
        assert_eq!(read("90m").unwrap(), now.timestamp_millis() - hour * 3 / 2);
        assert_eq!(read(" 2d ").unwrap(), now.timestamp_millis() - 48 * hour);
        assert_eq!(
            read("2026-12-24").unwrap(),
            now.timestamp_millis() + 12 * hour - 1
        );
        assert_eq!(
            read("2026-12-24 13:00").unwrap(),
            now.timestamp_millis() + hour
        );
        assert_eq!(read("1970-01-01T00:00:01Z").unwrap(), 1000);
        for wrong in [
            "",
            "d",
            "-1d",
            "yesterday",
            "2026-13-01",
            "9999999999999d",
            "3é",
        ] {
            assert!(read(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn output_tells_the_state_and_cannot_drive_the_terminal() {
        let dir = tempfile::tempdir().unwrap();
        drop(TrackingHub::start(dir.path(), "smtpd").unwrap());
        let mut event = TrackingEvent::about(
            "outbound",
            "message-1",
            "outbound",
            "failed",
            Facts {
                sender: Some("ann@example.test".to_string()),
                ..Facts::of("bob@remote.test", Outcome::Bounced)
            },
        );
        event.detail = Some("550 5.1.1 No \u{1b}[2J\u{202e}such user".to_string());
        record(dir.path(), vec![event]).unwrap();

        let search = Search {
            text: "remote.test".to_string(),
            limit: 5,
            ..Default::default()
        };
        let found = message_trace::search(dir.path(), &search).unwrap();
        let listed = list(&found, &message_trace::coverage(dir.path()).unwrap());
        assert!(
            listed.contains("from ann@example.test\n    bob@remote.test: "),
            "{listed}"
        );
        let history = message_trace::history(dir.path(), "message-1")
            .unwrap()
            .unwrap();
        let told = tell(&history, true).unwrap();
        for text in [listed, told] {
            assert!(text.contains("550 5.1.1 No"), "{text}");
            assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
        }
    }
}
