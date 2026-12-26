//! What administrators do, in the words of the Activity page. The console and
//! the command line tools do the same things, and call them the same.

use super::{
    ASKED, CHANGED, CREATED, DELETED, Entry, Kind, RESTORED, STOPPED, TURNED_OFF, TURNED_ON, Verb,
    turned,
};

const SENT: Verb = Verb("Sent", "send");
const SET_ASIDE: Verb = Verb("Set aside", "set aside");
const TAKEN_UP: Verb = Verb("Took up again", "take up again");

fn on(kind: Kind, action: &'static str, verb: Verb, what: String, object: &str) -> Entry {
    Entry::new(kind, action, verb, what).about(object)
}

/// A change that nobody has found words for yet. `how` is the request or the
/// command.
pub fn other(how: &str) -> Entry {
    Entry::new(
        Kind::Administrator,
        "other",
        Verb("Changed something", "change something"),
        format!("({how})"),
    )
}

// ---------------------------------------------------------------------------
// The administrator

pub fn signed_in(script: bool) -> Entry {
    let what = match script {
        true => "from a script, for the first time in a day",
        false => "to the console",
    };
    Entry::new(Kind::SignIn, "sign_in.done", super::SIGNED_IN, what)
}

pub fn first_administrator(name: &str) -> Entry {
    Entry::new(
        Kind::Administrator,
        "administrator.create",
        CREATED,
        format!("the first administrator, {name}"),
    )
}

pub fn administrator_password(name: &str, keep_app_passwords: bool) -> Entry {
    Entry::new(
        Kind::Administrator,
        "administrator.password",
        CHANGED,
        "the password of the administrator",
    )
    .detail("Name", name)
    .detail("App passwords", kept(keep_app_passwords))
    .discreet()
}

fn kept(keep: bool) -> &'static str {
    if keep { "kept" } else { "removed" }
}

pub fn administrator_two_factor(on: bool) -> Entry {
    Entry::new(
        Kind::Administrator,
        "administrator.two_factor",
        turned(on),
        "two-factor sign-in of the administrator",
    )
}

pub fn administrator_recovery_codes() -> Entry {
    Entry::new(
        Kind::Administrator,
        "administrator.recovery_codes",
        Verb("Made", "make"),
        "new recovery codes for the administrator",
    )
}

pub fn administrator_app_password(name: &str, create: bool) -> Entry {
    let verb = if create { CREATED } else { DELETED };
    Entry::new(
        Kind::Administrator,
        "administrator.app_password",
        verb,
        format!("the administrator's app password “{}”", name.trim()),
    )
}

// ---------------------------------------------------------------------------
// Mailboxes

pub fn mailbox_create(address: &str) -> Entry {
    let what = format!("the mailbox {address}");
    on(Kind::Mailbox, "mailbox.create", CREATED, what, address).discreet()
}

pub fn mailbox_delete(address: &str) -> Entry {
    let what = format!("the mailbox {address}");
    on(Kind::Mailbox, "mailbox.delete", DELETED, what, address)
}

pub fn mailbox_delete_with_domain(address: &str) -> Entry {
    let what = format!("the mailbox {address}, with its domain");
    on(Kind::Mailbox, "mailbox.delete", DELETED, what, address)
}

pub fn mailbox_password(address: &str, keep_app_passwords: bool) -> Entry {
    let what = format!("the password of {address}");
    on(Kind::Mailbox, "mailbox.password", CHANGED, what, address)
        .detail("App passwords", kept(keep_app_passwords))
        .discreet()
}

pub fn mailbox_quota(address: &str) -> Entry {
    let what = format!("how much {address} may store");
    on(Kind::Mailbox, "mailbox.quota", CHANGED, what, address)
}

pub fn mailbox_two_factor_off(address: &str) -> Entry {
    let what = format!("two-factor sign-in of {address}");
    on(
        Kind::Mailbox,
        "mailbox.two_factor",
        TURNED_OFF,
        what,
        address,
    )
}

pub fn mailbox_legal_hold(address: &str, hold: bool) -> Entry {
    let what = format!("legal hold for {address}");
    on(
        Kind::Mailbox,
        "mailbox.legal_hold",
        turned(hold),
        what,
        address,
    )
}

/// `kind` is `room` or `equipment`, or `None` for a person.
pub fn mailbox_resource(address: &str, kind: Option<&str>) -> Entry {
    let kind = match kind {
        Some("room") => "the mailbox of a room",
        Some(_) => "the mailbox of equipment",
        None => "the mailbox of a person",
    };
    let what = format!("{address} {kind}");
    let verb = Verb("Made", "make");
    on(Kind::Mailbox, "mailbox.resource", verb, what, address)
}

pub fn mailbox_approver(address: &str, approver: Option<&str>) -> Entry {
    let what = format!("who approves bookings of {address}");
    on(Kind::Mailbox, "mailbox.approver", CHANGED, what, address)
        .detail("Approved by", approver.unwrap_or("nobody"))
}

/// `what` is a folder, a calendar or an address book.
pub fn mailbox_share(owner: &str, what: &str, grantee: &str, access: Option<&str>) -> Entry {
    let what = format!("sharing {what} of {owner} with {grantee}");
    let (verb, access) = match access {
        Some(access) => (Verb("Started", "start"), access),
        None => (STOPPED, "none"),
    };
    on(Kind::Mailbox, "mailbox.share", verb, what, owner).detail("Access", access)
}

pub fn mailbox_search_index(address: Option<&str>) -> Entry {
    let of = address.map_or("all mailboxes".to_string(), |it| {
        format!("the mailbox {it}")
    });
    let what = format!("the search index of {of}, to be made again");
    let entry = Entry::new(Kind::Mailbox, "mailbox.search_index", DELETED, what);
    match address {
        Some(address) => entry.about(address),
        None => entry,
    }
}

// ---------------------------------------------------------------------------
// Aliases and routes

pub fn alias(address: &str, delete: bool) -> Entry {
    let verb = if delete { DELETED } else { CHANGED };
    let what = format!("the alias {address}");
    on(Kind::Address, "alias.change", verb, what, address)
}

pub fn catch_all(domain: &str, delete: bool) -> Entry {
    let verb = if delete { DELETED } else { CHANGED };
    let what = format!("the catch-all address of {domain}");
    on(Kind::Address, "catch_all.change", verb, what, domain)
}

pub fn role_addresses(domain: &str) -> Entry {
    let what = format!("the addresses that every domain should have, for {domain}");
    on(Kind::Address, "alias.roles", CREATED, what, domain)
}

pub fn route(domain: &str, delete: bool) -> Entry {
    let verb = if delete { DELETED } else { CHANGED };
    let what = match domain.trim() {
        "*" => "the delivery route for all other domains".to_string(),
        domain => format!("the delivery route for {domain}"),
    };
    on(Kind::Address, "route.change", verb, what, domain).discreet()
}

// ---------------------------------------------------------------------------
// Domains

pub fn domain_delete(domain: &str) -> Entry {
    let what = format!("the domain {domain}, with its mailboxes and aliases");
    on(Kind::Domain, "domain.delete", DELETED, what, domain)
}

pub fn domain_retention(domain: &str) -> Entry {
    let what = format!("how long mail in {domain} is kept");
    on(Kind::Domain, "domain.retention", CHANGED, what, domain)
}

pub fn retention_run() -> Entry {
    Entry::new(
        Kind::Domain,
        "domain.retention_run",
        DELETED,
        "mail that was older than its domain keeps it",
    )
}

pub fn domain_journal(domain: &str) -> Entry {
    let what = format!("where copies of all mail of {domain} go");
    on(Kind::Domain, "domain.journal", CHANGED, what, domain)
}

pub fn domain_two_factor(domain: &str, required: bool) -> Entry {
    let what = format!("the duty to use two-factor sign-in in {domain}");
    on(
        Kind::Domain,
        "domain.two_factor",
        turned(required),
        what,
        domain,
    )
}

pub fn domain_directory(domain: &str, enabled: bool) -> Entry {
    let what = format!("the address book of everybody in {domain}");
    on(
        Kind::Domain,
        "domain.directory",
        turned(enabled),
        what,
        domain,
    )
}

pub fn domain_free_busy(domain: &str, shared: bool) -> Entry {
    let what = format!("showing other domains when people in {domain} are busy");
    on(
        Kind::Domain,
        "domain.free_busy",
        turned(shared),
        what,
        domain,
    )
}

pub fn dkim_key(domain: &str, selector: &str, delete: bool) -> Entry {
    let verb = if delete { DELETED } else { CREATED };
    let what = format!("the signing key {} of {domain}", selector.trim());
    on(Kind::Domain, "domain.dkim_key", verb, what, domain).discreet()
}

pub fn key_source(brought: bool) -> &'static str {
    if brought {
        "brought along"
    } else {
        "made here"
    }
}

/// `key` is the domain and the selector.
pub fn arc_key(key: Option<(&str, &str)>) -> Entry {
    let what = "the signature of forwarded mail (ARC)";
    match key {
        Some((domain, selector)) => on(
            Kind::Domain,
            "domain.arc_key",
            TURNED_ON,
            what.to_string(),
            domain,
        )
        .detail("Key", format!("{selector} of {domain}")),
        None => Entry::new(Kind::Domain, "domain.arc_key", TURNED_OFF, what),
    }
}

// ---------------------------------------------------------------------------
// Settings

/// Which ones, and what they were, is found when they are changed.
pub fn settings<'a>(keys: impl Iterator<Item = &'a String>) -> Entry {
    let mut keys: Vec<&str> = keys.map(String::as_str).collect();
    let more = keys.len().saturating_sub(5);
    keys.truncate(5);
    let mut what = format!("the settings {}", keys.join(", "));
    if more > 0 {
        what.push_str(&format!(" and {more} more"));
    }
    Entry::new(Kind::Setting, "setting.change", CHANGED, what).discreet()
}

pub fn advice(id: &str, title: Option<&str>, dismiss: bool) -> Entry {
    let verb = if dismiss { SET_ASIDE } else { TAKEN_UP };
    let what = format!("the advice “{}”", title.unwrap_or(id));
    Entry::new(Kind::Setting, "advice.change", verb, what)
}

pub fn guide_step(title: &str, skip: bool) -> Entry {
    let verb = if skip { SET_ASIDE } else { TAKEN_UP };
    let what = format!("the step “{title}” of the setup guide");
    Entry::new(Kind::Setting, "guide.step", verb, what)
}

pub fn guide(away: bool) -> Entry {
    let verb = if away { SET_ASIDE } else { TAKEN_UP };
    Entry::new(Kind::Setting, "guide.put_away", verb, "the setup guide")
}

pub fn model_download(file: &str, from: &str) -> Entry {
    let verb = Verb("Downloaded", "download");
    let what = format!("the model {file} for sorting mail");
    Entry::new(Kind::Setting, "model.download", verb, what).detail("From", super::shown_text(from))
}

pub fn model_delete(file: &str) -> Entry {
    let what = format!("the model {file} for sorting mail");
    Entry::new(Kind::Setting, "model.delete", DELETED, what)
}

// ---------------------------------------------------------------------------
// Messages

pub fn complaint_delete(id: i64) -> Entry {
    let what = format!("the spam complaint number {id}");
    Entry::new(Kind::Message, "complaint.delete", DELETED, what)
}

pub fn test_message(from: &str, to: &str) -> Entry {
    let what = format!("a test message from {from} to {to}");
    on(Kind::Message, "message.test", SENT, what, from)
}

pub fn dmarc_reports() -> Entry {
    let what = "reports about forged mail to the domains that ask for them (DMARC)";
    Entry::new(Kind::Message, "message.dmarc_reports", SENT, what)
}

// ---------------------------------------------------------------------------
// Backups

pub fn backup_request() -> Entry {
    Entry::new(Kind::Backup, "backup.request", ASKED, "for a backup")
}

/// `of` is one account, or `None` for all there is.
pub fn backup_create(file: &str, of: Option<&str>) -> Entry {
    let what = match of {
        Some(address) => format!("a backup of {address}"),
        None => "a backup".to_string(),
    };
    let entry = Entry::new(Kind::Backup, "backup.create", CREATED, what).detail("File", file);
    match of {
        Some(address) => entry.about(address),
        None => entry,
    }
}

pub fn backup_upload(file: &str, to: &str) -> Entry {
    let verb = Verb("Uploaded", "upload");
    Entry::new(Kind::Backup, "backup.upload", verb, "a backup")
        .detail("File", file)
        .detail("To", super::shown_text(to))
}

pub fn backup_fetch(name: &str, file: &str) -> Entry {
    let verb = Verb("Downloaded", "download");
    Entry::new(
        Kind::Backup,
        "backup.download",
        verb,
        format!("the backup {name}"),
    )
    .detail("File", file)
}

/// `address` is one account, or `None` for the whole server.
pub fn backup_restore(backup: &str, address: Option<&str>) -> Entry {
    let (action, what) = match address {
        Some(address) => ("backup.restore_mailbox", format!("the mail of {address}")),
        None => ("backup.restore_server", "the whole server".to_string()),
    };
    let what = format!("{what} from a backup");
    let entry = Entry::new(Kind::Backup, action, RESTORED, what).detail("Backup", backup);
    match address {
        Some(address) => entry.about(address),
        None => entry,
    }
}

// ---------------------------------------------------------------------------
// Services and certificates

pub fn restart_request() -> Entry {
    let what = "for a restart of the services";
    Entry::new(Kind::Service, "service.request", ASKED, what)
}

/// `verb` is `start`, `stop`, `restart` or `reload`.
pub fn services(verb: &str, units: &str) -> Entry {
    let verb = match verb {
        "start" => Verb("Started", "start"),
        "stop" => STOPPED,
        "reload" => Verb("Reloaded", "reload"),
        _ => Verb("Restarted", "restart"),
    };
    let what = match units {
        "" => "the services".to_string(),
        units => format!("the services {units}"),
    };
    Entry::new(Kind::Service, "service.run", verb, what)
}

/// `failed` is what went wrong. The program that knows it, and is root, is not
/// the one that may open the database.
pub fn services_done(db: &std::path::Path, verb: &str, units: &str, failed: Option<&str>) {
    let entry = match verb {
        "paths" => data_paths().detail("Allowed", units),
        verb => services(verb, units),
    };
    let _ = super::change(db, entry, || match failed {
        Some(failed) => Err(anyhow::anyhow!(failed.to_string())),
        None => Ok(()),
    });
}

pub fn data_paths() -> Entry {
    let what = "where the services may write";
    Entry::new(Kind::Service, "service.paths", CHANGED, what)
}

pub fn certificate(test: bool) -> Entry {
    let (action, verb) = match test {
        true => ("certificate.test", Verb("Tested getting", "test getting")),
        false => ("certificate.issue", Verb("Got", "get")),
    };
    Entry::new(Kind::Service, action, verb, "a new certificate")
}

pub fn alert_test() -> Entry {
    Entry::new(Kind::Service, "alert.test", SENT, "a test alert")
}

/// What became of the test alert. It failed when nobody got it.
pub fn note_alerts(sent: &[crate::alerts::Sent]) {
    for one in sent {
        let how = one.error.as_deref().unwrap_or("sent");
        super::note(&one.recipient, None, Some(how.to_string()));
    }
    if !sent.is_empty() && sent.iter().all(|one| one.error.is_some()) {
        super::note_refused("nobody could be reached");
    }
}

pub fn database_init() -> Entry {
    let what = "the database, or brought it up to date";
    Entry::new(Kind::Service, "database.init", CREATED, what)
}
