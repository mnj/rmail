//! What administrators do to the outbound queue, as steps in the history of
//! the messages ([`rmail_common::message_trace`]).

use std::collections::HashMap;
use std::path::Path;

use anyhow::Result;
use rmail_common::message_trace::{Facts, Outcome as Fate};
use rmail_common::outbound::{QueueControl, control_path_for_eml};
use rmail_common::tracking::{self, TrackingEvent};

use crate::read_envelope_to;
use crate::spool::{self, Action, Outcome, Spool};

/// [`spool::apply`], recorded in the history of each message it changed. The
/// history is no reason to fail: what was done is done.
pub fn apply(mail_root: &Path, spool: Spool, names: &[String], action: Action) -> Result<Outcome> {
    // Afterwards the message may be gone.
    let messages: HashMap<&String, (String, String)> = names
        .iter()
        .take(spool::MAX_ACTION)
        .filter(|name| spool::valid_name(name))
        .filter_map(|name| Some((name, message(mail_root, spool, name)?)))
        .collect();
    let outcome = spool::apply(mail_root, spool, names, action)?;
    let events = messages
        .into_iter()
        .filter(|(name, _)| !outcome.skipped.iter().any(|skipped| skipped.name == **name))
        .map(|(name, (tracking_id, recipient))| {
            let (phase, fate) = match action {
                Action::Retry => ("retry", Some(Fate::Waiting)),
                Action::Promote { .. } => ("promote", None),
                Action::Delete if spool == Spool::Queue => ("delete", Some(Fate::Cancelled)),
                Action::Delete => ("remove_copy", None),
            };
            let facts = Facts {
                recipient: Some(recipient),
                outcome: fate,
                queue_file: Some(name.clone()),
                ..Default::default()
            };
            TrackingEvent::about("admin", tracking_id, "admin", phase, facts)
        })
        .collect();
    if let Err(error) = tracking::record(mail_root, events) {
        rmail_common::structured_log!(
            "warn", "queue", "history_not_written",
            { "error": format!("{error:#}") }
        );
    }
    Ok(outcome)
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
    use rmail_common::tracking::TrackingHub;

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
        let delete = |name: &str| apply(root, Spool::Queue, &[name.to_string()], Action::Delete);
        assert_eq!(delete(&name).unwrap().affected, 1);
        assert!(!tracking::tracking_db_path(root).exists());

        drop(TrackingHub::start(root, "outbound").unwrap());
        let name = queue("second@example.net");
        let names = [name.clone(), "1.gone.eml".to_string()];
        apply(root, Spool::Queue, &names, Action::Retry).unwrap();
        apply(
            root,
            Spool::Queue,
            &names[..1],
            Action::Promote { priority: 5 },
        )
        .unwrap();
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
        assert_eq!(delete(&name).unwrap().affected, 1);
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

    fn search_one(root: &Path, by: &Search) -> rmail_common::message_trace::Recipient {
        let mut found = search(root, by).unwrap();
        assert_eq!(found.messages.len(), 1);
        found.messages.remove(0).recipients.remove(0)
    }
}
