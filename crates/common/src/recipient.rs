//! Whose an address is.
//!
//! smtpd asks for the recipients clients name, and the outbound worker for
//! queued messages that find no way to a server. Both must come to the same
//! answer, or a message goes to somebody else depending on how it came.

use std::path::Path;

use anyhow::Result;

use crate::db::{self, Mailbox};

/// How return addresses are made for forwarded mail (see [`crate::srs`]).
#[derive(Debug, Clone, Default)]
pub struct Srs {
    /// `security.srs_domain`; empty when senders are not rewritten.
    pub domain: String,
    pub key: Vec<u8>,
}

/// What an address is on this server.
#[derive(Debug)]
pub enum Whose {
    Mailbox(Box<Mailbox>),
    /// A return address made here, and the address it goes back to.
    ReturnAddress(String),
    /// It looks like one, but was not made here or is too old.
    ForgedReturn(anyhow::Error),
    Alias(Vec<String>),
    Catchall(String),
    /// None of this server's addresses.
    Nobodys,
}

/// Mailbox first, then return address, alias and the domain's catchall. An
/// error is no answer: the address may be anybody's.
pub fn whose(db_path: &Path, srs: &Srs, address: &str) -> Result<Whose> {
    let Some((local, domain)) = address.rsplit_once('@') else {
        // A client on this host may leave the domain out.
        let mailbox = db::find_mailbox_by_localpart(db_path, address)?;
        return Ok(mailbox.map_or(Whose::Nobodys, |found| Whose::Mailbox(Box::new(found))));
    };
    if let Some(mailbox) = db::get_mailbox(db_path, address)? {
        return Ok(Whose::Mailbox(Box::new(mailbox)));
    }
    // A bounce to an address SRS rewrote goes back to the original sender,
    // not to whoever gets the rest of the domain's mail.
    let srs_domain = srs.domain.trim();
    if !srs_domain.is_empty()
        && domain.eq_ignore_ascii_case(srs_domain)
        && crate::srs::is_srs(local)
    {
        return Ok(match crate::srs::reverse(local, &srs.key) {
            Ok(original) => Whose::ReturnAddress(original),
            Err(error) => Whose::ForgedReturn(error),
        });
    }
    if let Some(targets) = db::get_alias_targets(db_path, address)? {
        return Ok(Whose::Alias(targets));
    }
    Ok(match db::get_catchall(db_path, domain)? {
        Some(target) => Whose::Catchall(target),
        None => Whose::Nobodys,
    })
}

/// Every address of `domain` lives on this server. A domain with its own
/// transport route is split: the server the route names has the rest.
pub fn hosted_here(db_path: &Path, domain: &str) -> Result<bool> {
    Ok(db::is_local_domain(db_path, domain)?
        && crate::transport::get_route(db_path, domain)?.is_none())
}

/// Where an address leads in the end, see [`leads_to`].
#[derive(Debug, Default)]
pub struct Leads {
    pub mailboxes: Vec<Mailbox>,
    /// Addresses that are none of this server's.
    pub elsewhere: Vec<String>,
}

/// Addresses [`leads_to`] looks at: aliases may lead to aliases.
const MAX_LED_THROUGH: usize = 1_000;

/// The mailboxes behind an address and the addresses elsewhere it is passed
/// on to, following [`whose`] to the end. Forged return addresses lead
/// nowhere.
pub fn leads_to(db_path: &Path, srs: &Srs, address: &str) -> Result<Leads> {
    let mut found = Leads::default();
    let mut seen: Vec<String> = Vec::new();
    let mut open = vec![address.to_string()];
    while let Some(address) = open.pop() {
        let Ok(address) = crate::domain::canonicalize_mailbox_address(&address) else {
            found.elsewhere.push(address);
            continue;
        };
        // Case counts: two old accounts may differ in nothing else, and for
        // addresses elsewhere it may matter there.
        if seen.contains(&address) {
            continue;
        }
        anyhow::ensure!(seen.len() < MAX_LED_THROUGH, "too many aliases");
        seen.push(address.clone());
        match whose(db_path, srs, &address)? {
            Whose::Mailbox(mailbox) => {
                let known = |one: &Mailbox| one.address == mailbox.address;
                if !found.mailboxes.iter().any(known) {
                    found.mailboxes.push(*mailbox);
                }
            }
            Whose::ReturnAddress(original) => open.push(original),
            Whose::ForgedReturn(_) => {}
            Whose::Alias(targets) => open.extend(targets),
            Whose::Catchall(target) => open.push(target),
            Whose::Nobodys => found.elsewhere.push(address),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_return_address_is_nobody_elses() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        db::init_db(&db).unwrap();
        db::add_mailbox(&db, "ann@here.test", None, None, None).unwrap();
        db::set_catchall(&db, "here.test", "ann@here.test").unwrap();
        let srs = Srs {
            domain: "here.test".into(),
            key: b"key".to_vec(),
        };
        let given = crate::srs::forward("bob@far.test", "here.test", b"key").unwrap();
        let lead = |srs: &Srs, address: &str| {
            let found = leads_to(&db, srs, address).unwrap();
            let boxes: Vec<_> = found.mailboxes.into_iter().map(|one| one.address).collect();
            (boxes, found.elsewhere)
        };
        let ann = || vec!["ann@here.test".to_string()];
        assert_eq!(lead(&srs, &given), (vec![], vec!["bob@far.test".into()]));
        // Not made here, or changed: to nobody.
        let forged = given.replace("far.test", "bad.test");
        assert_eq!(lead(&srs, &forged), (vec![], vec![]));
        // Everything else is the catchall's, and so are these where senders
        // are not rewritten.
        assert_eq!(lead(&srs, "Any@Here.test"), (ann(), vec![]));
        assert_eq!(
            lead(&srs, "Bob@Far.test"),
            (vec![], vec!["Bob@far.test".into()])
        );
        assert_eq!(lead(&Srs::default(), &given), (ann(), vec![]));
        // In rounds, and through a missing database.
        db::add_alias(&db, "one@far.test", &["two@far.test", "x@far.test"]).unwrap();
        db::add_alias(&db, "two@far.test", &["One@far.test", "ann@here.test"]).unwrap();
        assert_eq!(
            lead(&srs, "one@far.test"),
            (ann(), vec!["x@far.test".into()])
        );
        // The case of the sender's address may matter where it is.
        let given = crate::srs::forward("Bob.Smith@Far.test", "here.test", b"key").unwrap();
        for given in [given.clone(), given.replace("here.test", "Here.TEST")] {
            let (_, elsewhere) = lead(&srs, &given);
            assert_eq!(elsewhere, ["Bob.Smith@far.test"]);
        }
        std::fs::write(dir.path().join("damaged"), b"not a database").unwrap();
        assert!(leads_to(&dir.path().join("damaged"), &srs, "x@far.test").is_err());
    }

    /// Accounts from before new ones were made in lower case.
    #[test]
    fn two_accounts_may_differ_in_case_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("rmail.db");
        db::init_db(&db).unwrap();
        db::add_mailbox(&db, "ann@here.test", None, None, None).unwrap();
        let old = "INSERT INTO mailboxes (address) VALUES ('Ann@here.test'), ('Bob@here.test')";
        let conn = crate::sqlite_pool::connection(&db).unwrap();
        conn.execute_batch(old).unwrap();
        let both = ["ann@here.test", "Ann@here.test"];
        db::add_alias(&db, "all@here.test", &both).unwrap();
        let bob = ["bob@here.test", "BOB@here.test", "Bob@here.test"];
        db::add_alias(&db, "bobs@here.test", &bob).unwrap();
        for (address, expected) in [
            ("ann@here.test", vec!["ann@here.test"]),
            ("Ann@here.test", vec!["Ann@here.test"]),
            // As over SMTP: the one in lower case.
            ("ANN@here.test", vec!["ann@here.test"]),
            ("bob@here.test", vec!["Bob@here.test"]),
            ("All@here.test", vec!["Ann@here.test", "ann@here.test"]),
            // One account has one copy.
            ("bobs@here.test", vec!["Bob@here.test"]),
        ] {
            let found = leads_to(&db, &Srs::default(), address).unwrap();
            let mut boxes: Vec<_> = found.mailboxes.into_iter().map(|one| one.address).collect();
            boxes.sort();
            assert_eq!(boxes, expected, "{address}");
            assert!(found.elsewhere.is_empty(), "{address}");
        }
    }
}
