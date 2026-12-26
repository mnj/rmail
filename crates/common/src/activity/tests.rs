use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

use super::*;
use crate::settings;

struct Server {
    _dir: tempfile::TempDir,
    db: PathBuf,
}

fn server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("accounts.sqlite");
    crate::db::init_db(&db).unwrap();
    Server { _dir: dir, db }
}

fn admin() -> Actor {
    Actor::new("ann", Via::Script, Some("192.0.2.7".parse().unwrap()))
}

impl Server {
    fn all(&self) -> Vec<Stored> {
        self.find(&Filter::default())
    }

    fn find(&self, filter: &Filter) -> Vec<Stored> {
        list(&self.db, filter, None, MAX_PAGE).unwrap().entries
    }

    fn only(&self) -> Stored {
        let mut all = self.all();
        assert_eq!(all.len(), 1, "{all:#?}");
        all.remove(0)
    }

    fn sql(&self, sql: &str) {
        Connection::open(&self.db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn set(&self, changes: &[(&str, Value)]) -> Result<u64> {
        let changes: BTreeMap<String, Value> = changes
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect();
        let mut conn = settings::open(&self.db)?;
        change(&self.db, entries::settings(changes.keys()), || {
            settings::update(&mut conn, &changes)
        })
    }
}

#[test]
fn a_change_and_its_entry_are_made_together() {
    let server = server();
    let _acting = act_as(admin());
    let address = "ann@example.com";
    let alias = |targets: &[&str]| {
        change(&server.db, entries::alias(address, false), || {
            crate::db::add_alias(&server.db, address, targets)
        })
    };
    alias(&["bob@example.com"]).unwrap();
    let entry = server.only();
    assert_eq!(entry.summary, "Created the alias ann@example.com");
    assert_eq!((&*entry.who, &*entry.via), ("ann", "script"));
    assert_eq!(entry.address.as_deref(), Some("192.0.2.7"));
    assert_eq!(entry.object.as_deref(), Some(address));
    assert_eq!(entry.domain.as_deref(), Some("example.com"));
    assert_eq!(entry.result, "done");

    alias(&["carol@example.com"]).unwrap();
    let entry = server.all().remove(0);
    assert_eq!(entry.summary, "Changed the alias ann@example.com");
    let detail = &entry.details[0];
    assert_eq!(detail.before.as_deref(), Some("bob@example.com"));
    assert_eq!(detail.after.as_deref(), Some("carol@example.com"));
}

#[test]
fn nothing_is_recorded_when_nobody_is_at_work() {
    let server = server();
    crate::db::add_alias(&server.db, "ann@example.com", &["bob@example.com"]).unwrap();
    assert!(server.all().is_empty());
}

#[test]
fn an_entry_goes_when_its_transaction_does() {
    let server = server();
    let _acting = act_as(admin());
    let mut conn = Connection::open(&server.db).unwrap();
    let result: Result<()> = change(&server.db, entries::guide(true), || {
        let tx = conn.transaction()?;
        write_in(&tx)?;
        drop(tx);
        anyhow::bail!("the disk went away")
    });
    assert!(result.is_err());
    // What is left says that it did not happen.
    let entry = server.only();
    assert_eq!(entry.result, "failed");
    assert_eq!(entry.summary, "Tried to set aside the setup guide");
    assert_eq!(entry.reason.as_deref(), Some("the disk went away"));
}

#[test]
fn a_change_of_which_a_part_failed_says_so_in_one_entry() {
    let server = server();
    let _acting = act_as(admin());
    let mut conn = Connection::open(&server.db).unwrap();
    let result: Result<()> = change(&server.db, entries::guide(true), || {
        let tx = conn.transaction()?;
        write_in(&tx)?;
        tx.commit()?;
        anyhow::bail!("a directory could not be made")
    });
    assert!(result.is_err());
    let entry = server.only();
    assert_eq!(entry.result, "partly");
    assert_eq!(entry.summary, "Set aside the setup guide");
    assert_eq!(
        entry.reason.as_deref(),
        Some("a directory could not be made")
    );
}

#[test]
fn what_was_so_already_is_no_entry_and_a_refusal_is_one() {
    let server = server();
    let actor = admin();
    let _acting = act_as(actor.clone());
    change(&server.db, entries::guide(true), || {
        note_unchanged();
        Ok(())
    })
    .unwrap();
    assert!(server.all().is_empty());
    assert!(actor.is_noted());
    change(&server.db, entries::guide(true), || {
        note_refused("somebody was faster");
        Ok(())
    })
    .unwrap();
    assert_eq!(server.only().result, "failed");
}

#[test]
fn a_record_that_cannot_be_written_stops_no_change() {
    let server = server();
    let _acting = act_as(admin());
    // Any insert fails, as it would in a damaged table.
    server.sql(SCHEMA);
    server.sql(
        "CREATE TRIGGER broken BEFORE INSERT ON activity
         BEGIN SELECT RAISE(ABORT, 'broken'); END;",
    );
    change(&server.db, entries::alias("ann@example.com", false), || {
        crate::db::add_alias(&server.db, "ann@example.com", &["bob@example.com"])
    })
    .unwrap();
    assert_eq!(crate::db::list_aliases(&server.db).unwrap().len(), 1);
    assert!(server.all().is_empty());
    let running = start(&server.db, entries::backup_request());
    running.finish(&server.db, Ok(()));
}

#[test]
fn a_change_within_a_change_has_an_entry_of_its_own() {
    let server = server();
    let _acting = act_as(admin());
    change(&server.db, entries::domain_delete("example.com"), || {
        note("Outer", None, Some("before".into()));
        change(
            &server.db,
            entries::mailbox_delete("ann@example.com"),
            || {
                note("Inner", None, None);
                Ok(())
            },
        )?;
        note("Outer", None, Some("after".into()));
        Ok(())
    })
    .unwrap();
    let all = server.all();
    assert_eq!(all[0].action, "domain.delete");
    assert_eq!(all[0].details.len(), 2);
    assert_eq!(all[1].action, "mailbox.delete");
    assert_eq!(all[1].details[0].name, "Inner");
    assert_ne!(all[0].operation, all[1].operation);
}

#[test]
fn what_takes_long_is_there_from_its_start() {
    let server = server();
    let running = {
        let _acting = act_as(admin());
        start(&server.db, entries::backup_restore("a.tar.zst", None))
    };
    assert_eq!(server.only().result, "started");
    assert_eq!(
        server.only().summary,
        "Began to restore the whole server from a backup"
    );
    // Nobody is at work on the thread that ends it.
    let db = server.db.clone();
    std::thread::spawn(move || running.finish(&db, Err(&anyhow::anyhow!("no space"))))
        .join()
        .unwrap();
    let all = server.all();
    assert_eq!((&*all[0].result, &*all[0].who), ("failed", "ann"));
    assert_eq!(all[0].operation, all[1].operation);
    assert_eq!(all[0].reason.as_deref(), Some("no space"));
}

#[test]
fn settings_are_recorded_with_what_they_were() {
    let server = server();
    let _acting = act_as(admin());
    server
        .set(&[("outbound.sent_retention_days", 3.into())])
        .unwrap();
    let entry = server.only();
    assert!(
        entry.summary.starts_with("Changed the setting “"),
        "{}",
        entry.summary
    );
    assert_eq!(
        entry.object.as_deref(),
        Some("outbound.sent_retention_days")
    );
    assert_eq!(entry.domain, None);
    let detail = &entry.details[0];
    assert_eq!(detail.key.as_deref(), Some("outbound.sent_retention_days"));
    assert!(detail.before.as_ref().unwrap().ends_with("(as delivered)"));
    assert_eq!(detail.after.as_deref(), Some("3"));

    // The same again is no change.
    server
        .set(&[("outbound.sent_retention_days", 3.into())])
        .unwrap();
    assert_eq!(server.all().len(), 1);

    server
        .set(&[
            ("outbound.sent_retention_days", 4.into()),
            ("security.greylist_enabled", true.into()),
        ])
        .unwrap();
    let entry = server.all().remove(0);
    assert_eq!(entry.summary, "Changed 2 settings");
    assert_eq!(entry.object, None);
    assert_eq!(entry.details.len(), 2);
}

#[test]
fn no_entry_has_a_secret() {
    const SECRET: &str = "hunter2-hunter2";
    let server = server();
    let _acting = act_as(admin());
    let url = |host: &str| Value::from(format!("https://user:{SECRET}@{host}/{SECRET}?k={SECRET}"));
    server
        .set(&[
            ("alerts.webhook_url", url("hooks.example.com")),
            ("security.rspamd_url", url("rspamd.example.com")),
        ])
        .unwrap();
    server
        .set(&[
            ("alerts.webhook_url", url("other.example.com")),
            // Refused, and the error quotes it.
            ("outbound.sent_retention_days", SECRET.into()),
        ])
        .unwrap_err();
    server.set(&[("alerts.webhook_url", Value::Null)]).unwrap();
    let route = crate::transport::RouteAction::Relay {
        host: "relay.example.com".into(),
        port: 587,
        implicit_tls: false,
        username: Some(SECRET.into()),
        password: Some(SECRET.into()),
    };
    change(&server.db, entries::route("example.com", false), || {
        crate::transport::set_route(&server.db, "example.com", route)
    })
    .unwrap();
    let all = server.all();
    assert_eq!(all.len(), 4, "{all:#?}");
    assert!(!format!("{all:?}").contains(SECRET), "{all:#?}");
    assert_eq!(all[2].result, "failed");
    let shown = |entry: &Stored, key: &str| {
        let detail = entry
            .details
            .iter()
            .find(|it| it.key.as_deref() == Some(key));
        detail.unwrap().after.clone().unwrap()
    };
    assert_eq!(shown(&all[3], "alerts.webhook_url"), "set");
    assert_eq!(
        shown(&all[3], "security.rspamd_url"),
        "https://rspamd.example.com/…"
    );
    assert_eq!(shown(&all[1], "alerts.webhook_url"), "removed");
}

#[test]
fn an_entry_is_on_one_line_and_no_longer_than_that() {
    let server = server();
    let _acting = act_as(Actor::new("eve\u{1b}[2J\nroot", Via::Script, None));
    let mut entry = entries::mailbox_delete(&format!("{}@example.com", "a".repeat(100_000)))
        .detail("Name", "\u{202e}gpj.exe\r\nWho: ann");
    for number in 0..1000 {
        entry = entry.detail("Number", number);
    }
    record(&server.db, entry);
    let entry = server.only();
    let texts = [&entry.who, &entry.summary, entry.object.as_ref().unwrap()];
    for text in texts
        .into_iter()
        .chain(entry.details.iter().filter_map(|it| it.after.as_ref()))
    {
        assert!(text.chars().count() <= MAX_TEXT, "{}", text.len());
        assert!(
            !text.contains(['\n', '\r', '\u{1b}', '\u{202e}']),
            "{text:?}"
        );
    }
    assert_eq!(entry.details.len(), MAX_DETAILS + 1);
    assert_eq!(entry.details[MAX_DETAILS].name, "and 941 more");
}

#[test]
fn a_database_from_before_gets_the_table() {
    let server = server();
    server.sql("DROP TABLE IF EXISTS activity;");
    let _acting = act_as(admin());
    change(&server.db, entries::alias("ann@example.com", false), || {
        crate::db::add_alias(&server.db, "ann@example.com", &["bob@example.com"])
    })
    .unwrap();
    assert_eq!(server.only().action, "alias.change");
    server.sql("DROP TABLE IF EXISTS activity;");
    assert!(server.all().is_empty());
    server.sql("DROP TABLE IF EXISTS activity;");
    assert_eq!(prune(&server.db).unwrap(), 0);
    server.sql("DROP TABLE IF EXISTS activity;");
    FailedSignIns::default()
        .note(&server.db, Failure::Password, None)
        .unwrap();
    assert_eq!(server.all().len(), 1);
}

#[test]
fn guessing_passwords_does_not_fill_the_record() {
    const DAY: i64 = 24 * 60 * 60;
    let server = server();
    let failed = FailedSignIns::default();
    let from = |last: u32| Some(IpAddr::from(std::net::Ipv4Addr::from(0xc633_6400 + last)));
    let note = |address, at| {
        failed
            .note_at(&server.db, Failure::Password, address, at)
            .unwrap()
    };
    for at in 0..50 {
        note(from(1), 1000 + at);
    }
    let entry = server.only();
    assert_eq!(
        (entry.times, entry.at, entry.last_at),
        (50, 1000, Some(1049))
    );
    assert_eq!(entry.who, "");
    assert_eq!(entry.result, "failed");
    assert_eq!(entry.address.as_deref(), Some("198.51.100.1"));

    for last in 0..200 {
        note(from(last), 2000);
    }
    let all = server.all();
    assert_eq!(all.len(), 21);
    assert_eq!((all[0].address.as_deref(), all[0].times), (None, 180));
    assert!(all[0].summary.ends_with("from many addresses"));

    // Another kind of failure is not hidden by these.
    failed
        .note_at(&server.db, Failure::Code, from(250), 2000)
        .unwrap();
    assert_eq!(server.all().len(), 22);
    note(from(1), 1000 + DAY);
    assert_eq!(server.all().len(), 23);
    // Nor does one that was deleted come back to life.
    server.sql("DELETE FROM activity;");
    note(from(1), 1001 + DAY);
    assert_eq!(server.only().times, 1);
}

#[test]
fn old_entries_and_too_many_go() {
    const DAY: i64 = 24 * 60 * 60;
    let server = server();
    let _acting = act_as(admin());
    for number in 0..8 {
        record(&server.db, entries::complaint_delete(number));
    }
    let limits = |max_entries| crate::config::ActivityConfig {
        keep_days: 30,
        max_entries,
    };
    server.sql(&format!(
        "UPDATE activity SET at = {0} WHERE id <= 3;
         UPDATE activity SET last_at = {1} WHERE id = 3;",
        now() - 31 * DAY,
        now() - DAY
    ));
    let ids = || server.all().iter().map(|it| it.id).collect::<Vec<_>>();
    assert_eq!(prune_step(&server.db, &limits(1000), now()).unwrap(), 2);
    assert_eq!(ids(), [8, 7, 6, 5, 4, 3]);
    assert_eq!(prune_step(&server.db, &limits(2), now()).unwrap(), 4);
    assert_eq!(ids(), [8, 7]);
    // With the settings, and more than one step.
    server.sql(&format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200)
         INSERT INTO activity (at, who, via, kind, action, summary, result, operation)
         SELECT {}, 'x', 'script', 'setting', 'y', 'z', 'done', '' FROM n;",
        now()
    ));
    server
        .set(&[("activity.max_entries", 1000.into())])
        .unwrap();
    assert_eq!(prune(&server.db).unwrap(), 203);
    assert_eq!(server.all().len(), 500);
    assert!(server.set(&[("activity.keep_days", 0.into())]).is_err());
}

#[test]
fn entries_can_be_found() {
    let server = server();
    let bob = Actor::new("Bob", Via::CommandLine, None);
    for actor in [admin(), bob] {
        let _acting = act_as(actor);
        record(&server.db, entries::mailbox_create("Ann@Example.com"));
        record(&server.db, entries::mailbox_delete("50%_off@example.org"));
        record(&server.db, entries::domain_retention("example.com"));
    }
    server.sql("UPDATE activity SET at = id * 10;");
    let some = |text: &str| Some(text.to_string());
    let count = |filter: Filter| server.find(&filter).len();
    let all = Filter::default;
    assert_eq!(
        count(Filter {
            who: some("ann"),
            ..all()
        }),
        3
    );
    assert_eq!(
        count(Filter {
            who: some("an"),
            ..all()
        }),
        0
    );
    assert_eq!(
        count(Filter {
            kind: Some(Kind::Domain),
            ..all()
        }),
        2
    );
    assert_eq!(
        count(Filter {
            object: some("ann@example.COM"),
            ..all()
        }),
        2
    );
    assert_eq!(
        count(Filter {
            domain: some("EXAMPLE.com"),
            ..all()
        }),
        4
    );
    assert_eq!(
        count(Filter {
            from: Some(20),
            to: Some(40),
            ..all()
        }),
        3
    );
    assert_eq!(
        count(Filter {
            text: some("deleted 50%_off"),
            ..all()
        }),
        2
    );
    assert_eq!(
        count(Filter {
            text: some("5__"),
            ..all()
        }),
        0
    );
    assert_eq!(
        count(Filter {
            text: some("' OR 1=1 --"),
            ..all()
        }),
        0
    );
    assert_eq!(people(&server.db).unwrap(), ["Bob", "ann"]);

    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let page = list(&server.db, &Filter::default(), before, 4).unwrap();
        seen.extend(page.entries.iter().map(|it| it.id));
        before = page.next;
        if before.is_none() {
            break;
        }
    }
    assert_eq!(seen, [6, 5, 4, 3, 2, 1]);
}

#[test]
fn a_spreadsheet_gets_text_and_no_formulas() {
    let server = server();
    for who in [
        "=cmd|' /C calc'!A0",
        "+1",
        "-1",
        "@SUM(A1)",
        "  =1",
        "say \"hi\", ann",
    ] {
        let _acting = act_as(Actor::new(who, Via::Script, None));
        record(&server.db, entries::guide(true));
    }
    let rows: Vec<String> = server.all().iter().rev().map(csv_row).collect();
    for row in &rows[..5] {
        let who = row.split(',').nth(3).unwrap();
        assert!(who.starts_with("\"'"), "{who}");
    }
    assert!(rows[5].contains("\"say \"\"hi\"\", ann\""));
    let columns = CSV_HEADER.split(',').count();
    assert_eq!(rows[1].split("\",\"").count(), columns);
}
