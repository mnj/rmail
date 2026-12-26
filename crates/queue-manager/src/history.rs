//! What administrators do to the outbound queue, as steps in the history of
//! the messages ([`rmail_common::message_trace`]).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;
use rmail_common::activity::{self, Entry, Kind, Verb};
use rmail_common::message_trace::{Facts, Outcome as Fate};
use rmail_common::outbound::{QueueControl, control_path_for_eml};
use rmail_common::tracking::TrackingEvent;

use crate::read_envelope_to;
use crate::spool::{self, Action, Outcome, Spool};

/// What [`apply`] did.
#[derive(Debug)]
pub struct Applied {
    pub outcome: Outcome,
    /// The steps for the history of the messages that were changed. Whoever
    /// asked for the change writes them: a command with
    /// [`tracking::record`](rmail_common::tracking::record), a service with
    /// [`tracking::note`](rmail_common::tracking::note). Either way what was
    /// done is done, and the history is no reason to call it failed.
    pub events: Vec<TrackingEvent>,
}

/// [`spool::apply`], with what it means for the history of each message.
pub fn apply(mail_root: &Path, spool: Spool, names: &[String], action: Action) -> Result<Applied> {
    // Afterwards the message may be gone.
    let messages: HashMap<&String, (String, String)> = names
        .iter()
        .take(spool::MAX_ACTION)
        .filter(|name| spool::valid_name(name))
        .filter_map(|name| Some((name, message(mail_root, spool, name)?)))
        .collect();
    let mut events = Vec::new();
    // Each has the time from before its message was changed. The worker can
    // deliver one while the others still have their turn, and the last step
    // of a message is what became of it.
    let outcome = spool::apply_each(mail_root, spool, names, action, |name| {
        let Some((name, (tracking_id, recipient))) = messages.get_key_value(&name.to_string())
        else {
            return;
        };
        let (phase, fate) = match action {
            Action::Retry => ("retry", Some(Fate::Waiting)),
            Action::Promote { .. } => ("promote", None),
            Action::Delete if spool == Spool::Queue => ("delete", Some(Fate::Cancelled)),
            Action::Delete => ("remove_copy", None),
        };
        let facts = Facts {
            recipient: Some(recipient.clone()),
            outcome: fate,
            queue_file: Some(name.to_string()),
            ..Default::default()
        };
        events.push(TrackingEvent::about(
            "admin",
            tracking_id,
            "admin",
            phase,
            facts,
        ));
    })?;
    let skipped: HashSet<_> = outcome.skipped.iter().map(|one| Some(&one.name)).collect();
    events.retain(|event| {
        let facts = event.facts.as_ref();
        !skipped.contains(&facts.and_then(|facts| facts.queue_file.as_ref()))
    });
    Ok(Applied { outcome, events })
}

/// Messages that the record of a change names; of more, how many there are.
const NAMED: usize = 20;

/// [`apply`], recorded as something an administrator did (see
/// [`rmail_common::activity`]). The record names the files, which lead to the
/// history of each message, and nothing of what is in them.
pub fn apply_recorded(
    db: &Path,
    mail_root: &Path,
    spool: Spool,
    names: &[String],
    action: Action,
) -> Result<Applied> {
    let place = match spool {
        Spool::Queue | Spool::Inflight => "in the queue",
        Spool::Failed => "that could not be delivered",
        Spool::Sent => "that was sent",
    };
    let what = |count: usize| match count {
        1 => format!("a message {place}"),
        count => format!("{count} messages {}", place.replace("was", "were")),
    };
    let (key, verb) = match action {
        Action::Retry => ("message.retry", Verb("Sent again", "send again")),
        Action::Promote { .. } => ("message.promote", Verb("Put first", "put first")),
        Action::Delete => ("message.delete", activity::DELETED),
    };
    let entry = Entry::new(Kind::Message, key, verb, what(names.len()));
    activity::change(db, entry, || {
        let done = apply(mail_root, spool, names, action)?;
        if done.outcome.affected == 0 {
            activity::note_unchanged();
        }
        activity::note_what(what(done.outcome.affected));
        let skipped: HashSet<_> = done.outcome.skipped.iter().map(|one| &one.name).collect();
        let changed = names.iter().filter(|name| !skipped.contains(name));
        for name in changed.take(NAMED) {
            activity::note("Message", None, Some(name.clone()));
        }
        if done.outcome.affected > NAMED {
            let more = format!("and {} more", done.outcome.affected - NAMED);
            activity::note(&more, None, None);
        }
        Ok(done)
    })
}

/// The tracking id and the recipient of a message in a spool.
fn message(mail_root: &Path, spool: Spool, name: &str) -> Option<(String, String)> {
    let path = spool.dir(mail_root).join(name);
    let control = std::fs::read(control_path_for_eml(&path)).ok()?;
    let control: QueueControl = serde_json::from_slice(&control).ok()?;
    Some((control.tracking_id, read_envelope_to(&path).ok()??))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmail_common::message_trace::{Search, history, search};
    use rmail_common::outbound::queue_outbound;
    use rmail_common::tracking::{TrackingHub, record, tracking_db_path};

    /// Do it as a command does.
    fn change(root: &Path, spool: Spool, names: &[String], action: Action) -> Outcome {
        let done = apply(root, spool, names, action).unwrap();
        record(root, done.events).unwrap();
        done.outcome
    }

    #[test]
    fn what_an_administrator_does_is_in_the_history() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let queue = |to: &str| {
            let path = queue_outbound(root, to, b"Subject: x\r\n\r\nx\r\n", None).unwrap();
            path.file_name().unwrap().to_str().unwrap().to_string()
        };
        // Without a history nothing is recorded and nothing fails.
        let name = queue("first@example.net");
        let delete = |name: &str| change(root, Spool::Queue, &[name.to_string()], Action::Delete);
        assert_eq!(delete(&name).affected, 1);
        assert!(!tracking_db_path(root).exists());

        drop(TrackingHub::start(root, "outbound").unwrap());
        let name = queue("second@example.net");
        let names = [name.clone(), "1.gone.eml".to_string()];
        assert_eq!(
            change(root, Spool::Queue, &names, Action::Retry)
                .skipped
                .len(),
            1
        );
        change(
            root,
            Spool::Queue,
            &names[..1],
            Action::Promote { priority: 5 },
        );
        let find = |text: &str| {
            let search = Search {
                text: text.to_string(),
                limit: 10,
                ..Default::default()
            };
            search_one(root, &search)
        };
        let waiting = find("second@example.net");
        assert_eq!(waiting.outcome, Fate::Waiting);
        assert_eq!(waiting.queued.unwrap().name, name);
        assert_eq!(delete(&name).affected, 1);
        assert_eq!(find("second@example.net").outcome, Fate::Cancelled);

        let told = history(root, &name).unwrap().unwrap();
        let steps: Vec<_> = told.steps.iter().map(|step| step.text.as_str()).collect();
        assert_eq!(
            steps,
            [
                "An administrator started another attempt for second@example.net",
                "An administrator moved it to the front of the queue for second@example.net",
                "An administrator deleted it from the queue for second@example.net",
            ]
        );
    }

    #[test]
    fn a_message_delivered_while_others_are_retried_stays_delivered() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        drop(TrackingHub::start(root, "outbound").unwrap());
        let mut names: Vec<String> = Vec::new();
        for number in 0..40 {
            let to = format!("to{number}@example.net");
            let path = queue_outbound(root, &to, b"Subject: x\r\n\r\nx\r\n", None).unwrap();
            names.push(path.file_name().unwrap().to_str().unwrap().to_string());
        }
        names.sort();
        let first = Spool::Queue.dir(root).join(&names[0]);
        let (id, to) = message(root, Spool::Queue, &names[0]).unwrap();
        // The worker sends the first one while the last ones are changed.
        let delivered = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let sidecar = control_path_for_eml(&first);
                let attempts = |path: &Path| std::fs::metadata(path).unwrap().modified().unwrap();
                let before = attempts(&sidecar);
                while attempts(&sidecar) == before {
                    std::thread::yield_now();
                }
                // Another server takes longer than this to answer.
                std::thread::sleep(std::time::Duration::from_millis(2));
                std::fs::remove_file(&first).unwrap();
                TrackingEvent::about(
                    "outbound",
                    &id,
                    "delivery",
                    "delivered",
                    Facts::of(&to, Fate::Delivered),
                )
            });
            // The history is written afterwards, and the delivery before it.
            let done = apply(root, Spool::Queue, &names, Action::Retry).unwrap();
            let delivered = worker.join().unwrap();
            assert_eq!(done.outcome.affected, 40);
            let first = done
                .events
                .iter()
                .find(|event| event.message_id.as_ref() == Some(&id));
            assert!(first.unwrap().timestamp_ms <= delivered.timestamp_ms);
            record(root, vec![delivered.clone()]).unwrap();
            record(root, done.events).unwrap();
            delivered
        });
        assert!(delivered.timestamp_ms > 0);
        let told = history(root, &id).unwrap().unwrap();
        assert_eq!(told.message.unwrap().recipients[0].outcome, Fate::Delivered);
        let last = told.steps.last().unwrap();
        assert!(last.text.contains("took it"), "{}", last.text);
    }

    #[test]
    fn the_activity_record_has_how_many_and_no_subject() {
        let dir = tempfile::tempdir().unwrap();
        let (root, db) = (dir.path().join("mail"), dir.path().join("rmail.db"));
        rmail_common::db::init_db(&db).unwrap();
        let mut names = Vec::new();
        for number in 0..25 {
            let to = format!("bob{number}@example.net");
            let path = queue_outbound(&root, &to, b"Subject: hush\r\n\r\nx\r\n", None).unwrap();
            names.push(path.file_name().unwrap().to_str().unwrap().to_string());
        }
        let entries = || {
            activity::list(&db, &Default::default(), None, 10)
                .unwrap()
                .entries
        };
        let act = |names: &[String], action| {
            apply_recorded(&db, &root, Spool::Queue, names, action)
                .unwrap()
                .outcome
        };
        act(&names[..1], Action::Delete);
        let one = entries().remove(0);
        assert_eq!(one.summary, "Deleted a message in the queue");
        assert_eq!(one.details[0].after.as_ref(), Some(&names[0]));
        // The first is gone already: what was done counts, not what was asked.
        let done = act(&names, Action::Delete);
        assert_eq!((done.affected, done.skipped.len()), (24, 1));
        let many = entries().remove(0);
        assert_eq!(many.summary, "Deleted 24 messages in the queue");
        assert_eq!(many.details.len(), NAMED + 1);
        assert_eq!(many.details[NAMED].name, "and 4 more");
        let all = format!("{many:?}");
        assert!(!all.contains("hush") && !all.contains(&names[0]), "{all}");
        // Nothing left to delete, nothing to record.
        act(&names, Action::Delete);
        assert_eq!(entries().len(), 2);
    }

    fn search_one(root: &Path, by: &Search) -> rmail_common::message_trace::Recipient {
        let mut found = search(root, by).unwrap();
        assert_eq!(found.messages.len(), 1);
        found.messages.remove(0).recipients.remove(0)
    }
}
