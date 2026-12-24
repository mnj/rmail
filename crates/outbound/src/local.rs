//! Queued messages whose recipient turns out to have a mailbox here.
//!
//! smtpd files mail for its own accounts itself, so what is left are reports
//! about mail that failed, what one alias passes on to another, and mail for
//! an account created meanwhile. It goes out by way of DNS like the rest and
//! comes back in, which runs the account's filter rules. Where DNS does not
//! lead back here, because the domain has no MX record or this host cannot
//! reach its own public address, it would fail, and a failed report is one
//! nobody hears of. Such a message is filed right here instead, but for mail
//! that filter rules would have to see first: only smtpd runs those.

use std::path::Path;

use anyhow::Context;
use rmail_common::message_trace::Link;
use rmail_common::outbound::{QueueOptions, queue_outbound_with_options};
use rmail_common::recipient::{Leads, Srs, hosted_here, leads_to};
use rmail_common::tracking::new_tracking_id;
use rmail_common::transport::{self, RouteAction};
use rmail_common::{db, imap_state, srs, trace_headers};

/// How long a message for one of this server's mailboxes is tried the usual
/// way. Its server is this one, so there is no outage of days to wait for.
pub(crate) const PATIENCE: i64 = 60 * 60;

/// What the sender hears when some of those behind the address got it.
pub(crate) const NOT_TO_ALL: &str =
    "delivered to some of the mailboxes behind the address, but not to all";

/// A queued message and its envelope.
pub(crate) struct Message {
    pub from: Option<String>,
    pub to: String,
    pub body: Vec<u8>,
    /// This server wrote it, to say what became of another message.
    pub own_report: bool,
    pub require_tls: bool,
    pub tracking_id: String,
}

#[derive(Debug)]
pub(crate) enum Filed {
    /// The recipient is not this server's to deliver to.
    NotHere,
    Done,
    /// Some mailboxes do not have it yet, for this reason.
    Waiting {
        reason: anyhow::Error,
        /// They have no room for it. That can last, so even a message nobody
        /// hears of is given up when its time is over; anything else is for
        /// the administrator to put right.
        full: bool,
    },
}

/// Who gets `message`. Nobody hears when one without a sender fails, so it
/// goes to whoever it can. The others go to all or none: their sender hears
/// that they failed, which is wrong once some have them.
///
/// Only a report of this server's own is filed past somebody's filter rules,
/// which might refuse the message or pass it on. Those of the accounts in
/// `have` do not matter any more.
fn recipients(
    db_path: &Path,
    srs: &Srs,
    message: &Message,
    have: &[String],
) -> anyhow::Result<Leads> {
    let to = rmail_common::domain::canonicalize_mailbox_address(&message.to)?;
    let (local, domain) = to.rsplit_once('@').context("invalid recipient address")?;
    // An administrator said that this mail is not to be delivered.
    if let Some(route) = transport::lookup(db_path, domain)?
        && matches!(route.action, RouteAction::Reject { .. })
    {
        return Ok(Leads::default());
    }
    let mut found = leads_to(db_path, srs, &to)?;
    if !message.own_report {
        for mailbox in &found.mailboxes {
            if !have.contains(&mailbox.address)
                && db::get_active_sieve_script(db_path, &mailbox.address)
                    .with_context(|| format!("reading the filter rules of {}", mailbox.address))?
                    .is_some()
            {
                return Ok(Leads::default());
            }
        }
    }
    if message.from.is_some() {
        return Ok(if found.elsewhere.is_empty() {
            found
        } else {
            Leads::default()
        });
    }
    if found.mailboxes.is_empty() && found.elsewhere.iter().eq([&to]) {
        // The account that sent the message is gone. Return addresses are of
        // strangers, whose failed mail is nothing to the postmaster.
        if !message.own_report || srs::is_srs(local) || !hosted_here(db_path, domain)? {
            return Ok(Leads::default());
        }
        found = leads_to(db_path, srs, &format!("postmaster@{domain}"))?;
    }
    // An address here that does not exist would only bring it back.
    let mut elsewhere = Vec::new();
    for address in found.elsewhere {
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        if hosted_here(db_path, domain)? {
            rmail_common::structured_log!(
                "warn", "outbound", "local_target_unknown",
                { "recipient": message.to, "target": address }
            );
        } else {
            elsewhere.push(address);
        }
    }
    found.elsewhere = elsewhere;
    Ok(found)
}

/// File `message` in the mailboxes its recipient stands for, except for those
/// in `have`, and add who has it now. Where the address leads elsewhere, the
/// message is queued for there, as smtpd would do. An error leaves it open
/// whether the recipient is here.
pub(crate) fn file(
    db_path: &Path,
    mail_root: &Path,
    srs: &Srs,
    message: &Message,
    have: &mut Vec<String>,
) -> anyhow::Result<Filed> {
    let Leads {
        mut mailboxes,
        mut elsewhere,
    } = recipients(db_path, srs, message, have)
        .context("looking up the recipient on this server")?;
    if mailboxes.is_empty() && elsewhere.is_empty() {
        return Ok(Filed::NotHere);
    }
    mailboxes.retain(|mailbox| !have.contains(&mailbox.address));
    elsewhere.retain(|address| !have.contains(address));
    let from = message.from.as_deref();
    let content = [
        trace_headers::return_path(from).as_bytes(),
        message.body.as_slice(),
    ]
    .concat();
    let (mut done, mut missed) = (Vec::new(), Vec::new());
    for mailbox in mailboxes {
        let Some((local, domain)) = mailbox.address.split_once('@') else {
            continue;
        };
        let stored = imap_state::set_storage_quota(mail_root, domain, local, mailbox.quota_bytes)
            .and_then(|()| imap_state::deliver_message(mail_root, domain, local, &content));
        match stored {
            Ok(_) => done.push(mailbox.address),
            Err(error) => missed.push((mailbox.address, error)),
        }
    }
    for address in elsewhere {
        match send_on(mail_root, message, &address) {
            Ok(()) => done.push(address),
            Err(error) => missed.push((address, error)),
        }
    }
    for (address, error) in &missed {
        rmail_common::structured_log!(
            "error", "outbound", "local_filing_failed",
            { "recipient": address, "error": format!("{error:#}") }
        );
    }
    if !done.is_empty() {
        rmail_common::structured_log!(
            "warn", "outbound", "filed_locally",
            {
                "recipient": message.to,
                "delivered": done,
                "reason": "the recipient is on this server, but DNS and routes do not lead here"
            }
        );
        have.append(&mut done);
    }
    let is_full = |error: &anyhow::Error| error.is::<imap_state::StorageQuotaExceeded>();
    let full = missed.iter().all(|(_, error)| is_full(error));
    // The one an administrator can do something about, if there is one.
    let worst = missed.iter().position(|(_, error)| !is_full(error));
    if missed.is_empty() {
        return Ok(Filed::Done);
    }
    let (_, reason) = missed.swap_remove(worst.unwrap_or(0));
    Ok(Filed::Waiting { reason, full })
}

/// Queue `message`, which has no sender, for an address on another server.
fn send_on(mail_root: &Path, message: &Message, address: &str) -> anyhow::Result<()> {
    let options = QueueOptions {
        require_tls: message.require_tls,
        tracking_id: Some(new_tracking_id("message")),
        ..Default::default()
    };
    let link = Link::new(
        "outbound",
        &message.tracking_id,
        options.tracking_id.as_deref().unwrap_or_default(),
    );
    let file = queue_outbound_with_options(mail_root, address, &message.body, None, options)?;
    for event in link.queued(address, &file, None) {
        rmail_common::tracking::note(mail_root, event);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Server {
        _dir: tempfile::TempDir,
        db: std::path::PathBuf,
        root: std::path::PathBuf,
        srs: Srs,
    }

    impl Server {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (db, root) = (dir.path().join("rmail.db"), dir.path().join("mail"));
            db::init_db(&db).unwrap();
            for address in ["ann@here.test", "bob@here.test", "root@here.test"] {
                db::add_mailbox(&db, address, None, None, None).unwrap();
            }
            Self {
                _dir: dir,
                db,
                root,
                srs: Srs {
                    domain: "here.test".into(),
                    key: b"key".to_vec(),
                },
            }
        }

        fn alias(&self, address: &str, targets: &[&str]) {
            db::add_alias(&self.db, address, targets).unwrap();
        }

        fn message(&self, from: Option<&str>, to: &str) -> Message {
            Message {
                from: from.map(str::to_string),
                to: to.into(),
                body: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
                own_report: from.is_none(),
                require_tls: false,
                tracking_id: "message-test".into(),
            }
        }

        fn file_for(&self, message: &Message, have: &mut Vec<String>) -> Filed {
            file(&self.db, &self.root, &self.srs, message, have).unwrap()
        }

        /// Whether the message was for this server, and all have it.
        fn file(&self, from: Option<&str>, to: &str) -> bool {
            match self.file_for(&self.message(from, to), &mut Vec::new()) {
                Filed::Done => true,
                Filed::NotHere => false,
                waiting => panic!("{waiting:?}"),
            }
        }

        fn mail(&self, local: &str) -> usize {
            imap_state::load_folder(&self.root, "here.test", local, "INBOX")
                .map_or(0, |(_, messages)| messages.len())
        }

        /// The recipients of what was queued for other servers.
        fn sent_on(&self) -> Vec<String> {
            let queue = self.root.join("outbound/maildrop/queue");
            let mut found: Vec<_> = std::fs::read_dir(queue)
                .into_iter()
                .flatten()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.extension().is_some_and(|extension| extension == "eml"))
                .map(|path| {
                    let text = std::fs::read_to_string(path).unwrap();
                    assert!(!text.contains("X-RMail-Envelope-From"), "{text}");
                    let to = text
                        .lines()
                        .find_map(|line| line.strip_prefix("X-RMail-Envelope-To: "));
                    to.unwrap().to_string()
                })
                .collect();
            found.sort();
            found
        }
    }

    #[test]
    fn mail_for_an_address_of_this_server_is_filed() {
        let server = Server::new();
        server.alias("team@here.test", &["sales@here.test", "ann@here.test"]);
        server.alias("sales@here.test", &["bob@here.test", "team@here.test"]);
        assert!(server.file(Some("x@far.test"), "Ann@Here.Test"));
        assert_eq!(server.mail("ann"), 1);
        // Through aliases, once for each mailbox and without going in rounds.
        assert!(server.file(None, "team@here.test"));
        assert_eq!((server.mail("ann"), server.mail("bob")), (2, 1));
        assert!(!server.file(Some("x@far.test"), "who@far.test"));
        assert!(!server.file(None, "who@far.test"));
    }

    #[test]
    fn an_alias_that_leads_away_as_well() {
        let server = Server::new();
        server.alias("both@here.test", &["ann@here.test", "x@far.test"]);
        // Its sender hears that it failed, as a whole.
        assert!(!server.file(Some("bob@here.test"), "both@here.test"));
        assert_eq!(server.mail("ann"), 0);
        assert!(server.sent_on().is_empty());
        // Nobody would hear that a report did.
        assert!(server.file(None, "both@here.test"));
        assert_eq!(server.mail("ann"), 1);
        assert_eq!(server.sent_on(), ["x@far.test"]);
    }

    /// Accounts from before new ones were made in lower case.
    #[test]
    fn accounts_that_differ_in_case_only_stay_apart() {
        let server = Server::new();
        let conn = rmail_common::sqlite_pool::connection(&server.db).unwrap();
        conn.execute_batch("INSERT INTO mailboxes (address) VALUES ('Ann@here.test')")
            .unwrap();
        server.alias("both@here.test", &["Ann@here.test", "ann@here.test"]);
        db::put_sieve_script(&server.db, "ann@here.test", "main", "keep;").unwrap();
        db::set_active_sieve_script(&server.db, "ann@here.test", Some("main")).unwrap();
        assert!(server.file(None, "Ann@here.test"));
        assert_eq!((server.mail("Ann"), server.mail("ann")), (1, 0));
        assert!(server.file(None, "ANN@here.test"));
        assert_eq!((server.mail("Ann"), server.mail("ann")), (1, 1));
        assert!(server.file(None, "both@here.test"));
        assert_eq!((server.mail("Ann"), server.mail("ann")), (2, 2));
        // The rules are of the one account only.
        assert!(server.file(Some("x@far.test"), "Ann@here.test"));
        assert!(!server.file(Some("x@far.test"), "ann@here.test"));
        assert_eq!((server.mail("Ann"), server.mail("ann")), (3, 2));
    }

    #[test]
    fn a_report_about_forwarded_mail_goes_to_who_sent_it() {
        let server = Server::new();
        db::set_catchall(&server.db, "here.test", "ann@here.test").unwrap();
        let to = srs::forward("x@far.test", "here.test", &server.srs.key).unwrap();
        assert!(server.file(None, &to));
        assert_eq!(server.sent_on(), ["x@far.test"]);
        let forged = to.replace("far.test", "bad.test");
        assert!(!server.file(None, &forged));
        assert_eq!(server.sent_on().len(), 1);
        // Their server may tell the case apart.
        let to = srs::forward("Bob.Smith@far.test", "here.test", &server.srs.key).unwrap();
        assert!(server.file(None, &to));
        assert_eq!(server.sent_on(), ["Bob.Smith@far.test", "x@far.test"]);
        assert_eq!((server.mail("ann"), server.mail("root")), (0, 0));
    }

    #[test]
    fn reports_to_an_account_that_is_gone_reach_the_postmaster() {
        let server = Server::new();
        assert!(!server.file(None, "gone@here.test"));
        server.alias("postmaster@here.test", &["root@here.test"]);
        assert!(server.file(None, "gone@here.test"));
        assert_eq!(server.mail("root"), 1);
        assert!(!server.file(Some("x@far.test"), "gone@here.test"));
        // Without a sender, but from somebody else.
        let mut stranger = server.message(None, "gone@here.test");
        stranger.own_report = false;
        let filed = server.file_for(&stranger, &mut Vec::new());
        assert!(matches!(filed, Filed::NotHere));
        // An old return address, now that senders are not rewritten.
        let to = srs::forward("x@far.test", "here.test", b"old").unwrap();
        let srs = Srs::default();
        let message = server.message(None, &to);
        let filed = file(&server.db, &server.root, &srs, &message, &mut Vec::new());
        assert!(matches!(filed.unwrap(), Filed::NotHere));
        // The postmaster is gone as well: it does not go in rounds.
        server.alias("postmaster@here.test", &["left@here.test"]);
        assert!(!server.file(None, "gone@here.test"));
        assert!(server.sent_on().is_empty());
        assert_eq!(server.mail("root"), 1);
    }

    #[test]
    fn a_route_that_refuses_mail_is_heeded() {
        let server = Server::new();
        let reject = |reply: &str| RouteAction::Reject {
            reply: reply.into(),
        };
        for (domain, reply) in [("here.test", "550 5.1.1 no"), ("*", "451 4.3.0 later")] {
            transport::set_route(&server.db, domain, reject(reply)).unwrap();
            assert!(!server.file(None, "ann@here.test"));
            assert!(!server.file(Some("x@far.test"), "ann@here.test"));
            transport::delete_route(&server.db, domain).unwrap();
        }
        assert!(server.file(None, "ann@here.test"));
        // Another server has the rest of the domain.
        server.alias("postmaster@here.test", &["root@here.test"]);
        let relay = RouteAction::Relay {
            host: "mx.far.test".into(),
            port: 25,
            implicit_tls: false,
            username: None,
            password: None,
        };
        transport::set_route(&server.db, "here.test", relay).unwrap();
        assert!(!server.file(None, "gone@here.test"));
        assert!(server.file(None, "ann@here.test"));
        assert_eq!((server.mail("ann"), server.mail("root")), (2, 0));
    }

    #[test]
    fn those_who_have_it_do_not_get_it_again() {
        let server = Server::new();
        server.alias(
            "all@here.test",
            &[
                "ann@here.test",
                "bob@here.test",
                "root@here.test",
                "x@far.test",
            ],
        );
        db::set_mailbox_quota(&server.db, "bob@here.test", Some(1)).unwrap();
        // The account's directory cannot be made.
        std::fs::create_dir_all(server.root.join("here.test")).unwrap();
        let blocked = server.root.join("here.test/root");
        std::fs::write(&blocked, b"").unwrap();
        let (message, mut have) = (server.message(None, "all@here.test"), Vec::new());
        for _ in 0..2 {
            let filed = server.file_for(&message, &mut have);
            assert!(
                matches!(filed, Filed::Waiting { full: false, .. }),
                "{filed:?}"
            );
        }
        std::fs::remove_file(&blocked).unwrap();
        let filed = server.file_for(&message, &mut have);
        assert!(
            matches!(filed, Filed::Waiting { full: true, .. }),
            "{filed:?}"
        );
        assert_eq!(server.mail("bob"), 0);
        db::set_mailbox_quota(&server.db, "bob@here.test", None).unwrap();
        assert!(matches!(server.file_for(&message, &mut have), Filed::Done));
        assert_eq!(
            ["ann", "bob", "root"].map(|local| server.mail(local)),
            [1, 1, 1]
        );
        assert_eq!(server.sent_on(), ["x@far.test"]);
    }

    #[test]
    fn mail_is_not_filed_past_somebodys_rules() {
        let server = Server::new();
        let rule = |address: &str, script: &str| {
            db::save_active_sieve_script(&server.db, address, "all", script, false).unwrap();
        };
        rule("ann@here.test", "require \"reject\"; reject \"no\";");
        rule("bob@here.test", "redirect \"ann@here.test\";");
        server.alias("both@here.test", &["root@here.test", "bob@here.test"]);
        server.alias("root2@here.test", &["root@here.test"]);
        for to in ["ann@here.test", "bob@here.test", "both@here.test"] {
            assert!(!server.file(Some("x@far.test"), to), "{to}");
            // Without a sender, and not known to be a report of ours.
            let mut stranger = server.message(None, to);
            stranger.own_report = false;
            let filed = server.file_for(&stranger, &mut Vec::new());
            assert!(matches!(filed, Filed::NotHere), "{to}: {filed:?}");
        }
        assert_eq!(
            ["ann", "bob", "root"].map(|local| server.mail(local)),
            [0, 0, 0]
        );
        // Our own reports, and mail for those without rules.
        assert!(server.file(None, "both@here.test"));
        assert!(server.file(Some("x@far.test"), "root2@here.test"));
        assert_eq!((server.mail("bob"), server.mail("root")), (1, 2));
        // Who has it already may have rules by now.
        let message = server.message(Some("x@far.test"), "both@here.test");
        let mut have = vec!["bob@here.test".to_string()];
        assert!(matches!(server.file_for(&message, &mut have), Filed::Done));
        assert_eq!((server.mail("bob"), server.mail("root")), (1, 3));
        // Rules that are switched off do not count.
        db::set_active_sieve_script(&server.db, "ann@here.test", None).unwrap();
        assert!(server.file(Some("x@far.test"), "ann@here.test"));
        assert_eq!(server.mail("ann"), 1);

        // It cannot be told whether there are any: neither filed nor failed.
        let conn = rusqlite::Connection::open(&server.db).unwrap();
        conn.execute_batch("ALTER TABLE sieve_scripts RENAME TO away")
            .unwrap();
        let message = server.message(Some("x@far.test"), "ann@here.test");
        let unread = file(
            &server.db,
            &server.root,
            &server.srs,
            &message,
            &mut Vec::new(),
        );
        assert!(unread.is_err());
        assert!(server.file(None, "ann@here.test"));
        assert_eq!(server.mail("ann"), 2);
    }

    #[test]
    fn a_failed_lookup_is_no_answer() {
        let server = Server::new();
        let damaged = server.root.with_file_name("damaged.db");
        std::fs::write(&damaged, b"this is not a database").unwrap();
        let message = server.message(None, "x@far.test");
        let unread = file(
            &damaged,
            &server.root,
            &server.srs,
            &message,
            &mut Vec::new(),
        );
        assert!(unread.is_err());
    }
}
