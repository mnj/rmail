//! Interleavings, crashes and concurrent processes. Every test ends by
//! comparing the index with the files on disk.

use super::*;
use crate::imap_state::{
    self, account_maildir, append_message, append_staging_path, copy_message_by_uid,
    create_folder_with_special_use, delete_messages_by_uid, deliver_message, deliver_message_to,
    init_account, load_folder, move_message_by_uid, publish_staged_append, replace_message,
    set_uid_flags, state_db_path, transfer_messages_by_uid,
};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;

const D: &str = "example.test";
const L: &str = "user";

pub(crate) fn account() -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    init_account(td.path(), D, L).unwrap();
    td
}

fn dir(root: &Path, folder: &str) -> PathBuf {
    mailbox_dir(root, D, L, folder).unwrap()
}

pub(crate) fn db(root: &Path) -> Connection {
    let conn = Connection::open(state_db_path(root, D, L)).unwrap();
    conn.busy_timeout(Duration::from_secs(20)).unwrap();
    conn
}

/// What another delivery agent does.
fn drop_file(root: &Path, folder: &str, name: &str) {
    let dir = dir(root, folder);
    fs::write(
        dir.join("tmp").join(name),
        format!("Subject: {name}\r\n\r\n"),
    )
    .unwrap();
    fs::rename(dir.join("tmp").join(name), dir.join("new").join(name)).unwrap();
}

fn scans(root: &Path, folder: &str) -> i64 {
    db(root)
        .query_row(
            "SELECT reconcile_count FROM folders WHERE name = ?1",
            [folder],
            |row| row.get(0),
        )
        .unwrap()
}

/// The bodies in a folder, each of which must be there once.
fn bodies(root: &Path, folder: &str) -> BTreeSet<String> {
    let (_, messages) = load_folder(root, D, L, folder).unwrap();
    let count = messages.len();
    let bodies = messages
        .into_iter()
        .map(|message| fs::read_to_string(message.path).unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        bodies.len(),
        count,
        "a message is indexed twice in {folder}"
    );
    bodies
}

/// The rows of every folder are exactly the files on disk, UIDs are below
/// UIDNEXT, and the storage total is right.
fn assert_consistent(root: &Path) {
    let conn = db(root);
    let folders = conn
        .prepare("SELECT id, name, uidnext FROM folders")
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    for (id, name, uidnext) in folders {
        let mut rows = BTreeSet::new();
        let mut statement = conn
            .prepare("SELECT subdir, filename, uid FROM messages WHERE folder_id = ?1")
            .unwrap();
        let mut found = statement.query([id]).unwrap();
        while let Some(row) = found.next().unwrap() {
            rows.insert((row.get::<_, String>(0).unwrap(), row.get(1).unwrap()));
            assert!(row.get::<_, i64>(2).unwrap() < uidnext);
        }
        let mut files = BTreeSet::new();
        for subdir in ["new", "cur"] {
            for entry in fs::read_dir(dir(root, &name).join(subdir)).unwrap() {
                files.insert((
                    subdir.to_string(),
                    entry.unwrap().file_name().into_string().unwrap(),
                ));
            }
        }
        assert_eq!(rows, files, "{name}");
    }
    let (used, sum): (i64, i64) = conn
        .query_row(
            "SELECT used_bytes, (SELECT COALESCE(SUM(size), 0) FROM messages)
             FROM account_settings",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(used, sum, "storage total");
    crate::folder_view::tests::assert_totals(&conn);
}

/// Let every recheck fall due, until nothing is left to look for.
fn settle(root: &Path) {
    for _ in 0..3 {
        hooks::advance_clock_ms(2 * RECHECK_MS);
        load_all(root);
    }
}

fn load_all(root: &Path) {
    for folder in ["INBOX", "Archive"] {
        load_folder(root, D, L, folder).unwrap();
    }
}

fn staged(root: &Path, body: &str) -> PathBuf {
    let path = append_staging_path(root, D, L).unwrap();
    fs::write(&path, body).unwrap();
    path
}

/// Every way rMail changes a folder's files, on an account whose INBOX holds
/// UIDs 1 to 3, with the folders it changes.
type Operation = (&'static str, &'static [&'static str], fn(&Path));
const OPERATIONS: &[Operation] = &[
    ("deliver", &["INBOX"], |root| {
        deliver_message(root, D, L, b"own").unwrap();
    }),
    ("staged append", &["INBOX"], |root| {
        let path = staged(root, "own");
        publish_staged_append(root, D, L, "INBOX", &path, vec![], None).unwrap();
    }),
    ("copy", &["Archive"], |root| {
        copy_message_by_uid(root, D, L, "INBOX", 1, "Archive").unwrap();
    }),
    ("move", &["INBOX", "Archive"], |root| {
        move_message_by_uid(root, D, L, "INBOX", 1, "Archive").unwrap();
    }),
    ("batch copy", &["Archive"], |root| {
        transfer_messages_by_uid(root, D, L, "INBOX", &[1, 2], "Archive", false).unwrap();
    }),
    ("batch move", &["INBOX", "Archive"], |root| {
        transfer_messages_by_uid(root, D, L, "INBOX", &[1, 2], "Archive", true).unwrap();
    }),
    ("expunge", &["INBOX"], |root| {
        delete_messages_by_uid(root, D, L, "INBOX", &[1, 2]).unwrap();
    }),
    ("replace", &["INBOX"], |root| {
        let staged = imap_state::StagedAppend {
            path: staged(root, "own"),
            flags: vec![],
            internal_date: None,
        };
        replace_message(root, D, L, "INBOX", 1, "INBOX", staged).unwrap();
    }),
];

pub(crate) fn seeded() -> tempfile::TempDir {
    let td = account();
    for index in 1..=3 {
        append_message(
            td.path(),
            D,
            L,
            "INBOX",
            format!("message {index}").as_bytes(),
            vec![],
        )
        .unwrap();
    }
    load_all(td.path());
    td
}

#[test]
fn own_changes_need_no_scan() {
    for (name, folders, operation) in OPERATIONS {
        let td = seeded();
        // Settled, so that the scan below leaves no recheck due.
        settle(td.path());
        let before = folders.iter().map(|f| scans(td.path(), f)).sum::<i64>();
        operation(td.path());
        load_all(td.path());
        let after = folders.iter().map(|f| scans(td.path(), f)).sum::<i64>();
        assert_eq!(before, after, "{name} caused a scan");
        assert_consistent(td.path());
    }
}

/// The danger in storing a generation without a scan: another program's file
/// lands between rMail's look at the directory and its own change.
#[test]
fn a_file_dropped_during_any_own_change_is_found() {
    for coarse in [false, true] {
        for point in ["change:begun", "change:made", "change:recorded"] {
            for (name, folders, operation) in OPERATIONS {
                for folder in *folders {
                    let context = format!("{name}, {folder}, {point}, coarse: {coarse}");
                    // On a thread of its own, for its own clock.
                    let (folder, operation) = (folder.to_string(), *operation);
                    std::thread::spawn(move || {
                        if coarse {
                            hooks::use_coarse_stamps();
                        }
                        let td = seeded();
                        settle(td.path());
                        let (root, dropped) = (td.path().to_path_buf(), Rc::new(Cell::new(false)));
                        let (seen, target) = (dropped.clone(), folder.clone());
                        hooks::set(move |at| {
                            if at == point && !seen.replace(true) {
                                drop_file(&root, &target, "foreign");
                            }
                        });
                        operation(td.path());
                        hooks::clear();
                        assert!(dropped.get());
                        hooks::advance_clock_ms(RECHECK_MS);
                        assert!(
                            bodies(td.path(), &folder).contains("Subject: foreign\r\n\r\n"),
                            "not found"
                        );
                        load_all(td.path());
                        assert_consistent(td.path());
                    })
                    .join()
                    .unwrap_or_else(|_| panic!("{context}"));
                }
            }
        }
    }
}

/// A file that arrived before rMail's own change is not covered up by it.
#[test]
fn a_file_dropped_before_an_own_change_is_found_at_once() {
    for (name, folders, operation) in OPERATIONS {
        for folder in *folders {
            let td = seeded();
            // Straight to the change, past the scan that most callers do.
            let conn = db(td.path());
            let id = imap_state::folder_id(&conn, folder).unwrap().unwrap();
            drop_file(td.path(), folder, "foreign");
            let change = OwnChange::begin(&conn, &dir(td.path(), folder), id).unwrap();
            change.record(&conn).unwrap();
            assert!(bodies(td.path(), folder).contains("Subject: foreign\r\n\r\n"));
            drop_file(td.path(), folder, "another");
            operation(td.path());
            assert!(
                bodies(td.path(), folder).contains("Subject: another\r\n\r\n"),
                "{name}, {folder}"
            );
            assert_consistent(td.path());
        }
    }
}

/// The other program's change that the index does not know about yet: all
/// messages in `new/` go to `cur/`, during one of rMail's own changes.
fn move_to_cur_unnoticed(root: &Path) {
    let inbox = dir(root, "INBOX");
    let mut moved = false;
    hooks::set(move |at| {
        if at == "change:begun" && !std::mem::replace(&mut moved, true) {
            for file in fs::read_dir(inbox.join("new")).unwrap() {
                let file = file.unwrap();
                fs::rename(file.path(), inbox.join("cur").join(file.file_name())).unwrap();
            }
        }
    });
    deliver_message(root, D, L, b"meanwhile").unwrap();
    hooks::clear();
}

#[test]
fn a_file_moved_to_cur_unnoticed_is_still_the_message() {
    let uids = |root: &Path| {
        ["INBOX", "Archive"].map(|folder| {
            let (_, messages) = load_folder(root, D, L, folder).unwrap();
            messages.iter().map(|m| m.uid).collect::<Vec<_>>()
        })
    };
    let across: Operation = ("across accounts", &[], |root| {
        let mailbox = |localpart, mailbox| imap_state::MailboxRef {
            domain: D,
            localpart,
            mailbox,
        };
        init_account(root, D, "other").unwrap();
        let moved = imap_state::transfer_messages_between_accounts(
            root,
            mailbox(L, "INBOX"),
            &[1, 2],
            mailbox("other", "INBOX"),
            true,
            |_| true,
        );
        assert_eq!(moved.unwrap(), [(1, 1), (2, 2)]);
    });
    for (name, _, operation) in OPERATIONS.iter().chain([&across]) {
        let control = seeded();
        deliver_message(control.path(), D, L, b"meanwhile").unwrap();
        operation(control.path());

        let td = seeded();
        move_to_cur_unnoticed(td.path());
        let (_, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
        assert!(!messages[0].path.exists(), "the test needs it unnoticed");
        assert_eq!(
            crate::maildir::read_message_file(&messages[0].path).unwrap(),
            b"message 1"
        );
        operation(td.path());
        settle(td.path());
        assert_eq!(uids(td.path()), uids(control.path()), "{name}");
        assert_consistent(td.path());
    }
}

#[test]
fn a_file_replaced_during_an_own_change_gets_its_new_size() {
    for (name, _, operation) in OPERATIONS {
        let td = seeded();
        let (_, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
        // UID 3 is the one that no operation touches.
        let (path, spare) = (
            messages[2].path.clone(),
            dir(td.path(), "INBOX").join("tmp/spare"),
        );
        let mut replaced = false;
        hooks::set(move |at| {
            if at == "change:begun" && !std::mem::replace(&mut replaced, true) {
                fs::write(&spare, [b'y'; 5000]).unwrap();
                fs::rename(&spare, &path).unwrap();
            }
        });
        operation(td.path());
        hooks::clear();
        settle(td.path());
        let (_, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
        let message = messages.iter().find(|m| m.uid == 3).unwrap();
        assert_eq!(message.size, 5000, "{name}");
        assert_consistent(td.path());
    }
}

/// With timestamps as coarse as FAT's from a file server whose clock is
/// behind, nothing in them says that a directory changed a moment ago.
#[test]
fn a_file_server_with_a_slow_clock_hides_nothing() {
    for own in [false, true] {
        for point in ["scan:listed", "after"] {
            std::thread::spawn(move || {
                let td = seeded();
                hooks::use_coarse_stamps();
                hooks::advance_clock_ms(10_000);
                settle(td.path());
                // A new step of 2 seconds, for both files.
                let step = || millis(SystemTime::now()) / 2_000;
                let seeded_in = step();
                while step() == seeded_in {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // The kernel's clock for timestamps runs a little behind.
                std::thread::sleep(Duration::from_millis(50));
                if own {
                    deliver_message(td.path(), D, L, b"own").unwrap();
                } else {
                    drop_file(td.path(), "INBOX", "first");
                }
                hooks::advance_clock_ms(RECHECK_MS);
                let root = td.path().to_path_buf();
                let mut dropped = false;
                hooks::set(move |at| {
                    if at == point && !std::mem::replace(&mut dropped, true) {
                        drop_file(&root, "INBOX", "second");
                    }
                });
                load_folder(td.path(), D, L, "INBOX").unwrap();
                hooks::at("after");
                hooks::clear();
                settle(td.path());
                assert!(bodies(td.path(), "INBOX").contains("Subject: second\r\n\r\n"));
                assert_consistent(td.path());
            })
            .join()
            .unwrap_or_else(|_| panic!("own: {own}, {point}"));
        }
    }
}

/// Copies are on disk before anything relies on them, and are made without
/// keeping other sessions waiting.
#[test]
fn copies_are_synced_before_they_are_indexed() {
    let across: Operation = ("across accounts", &[], |root| {
        let mailbox = |localpart| imap_state::MailboxRef {
            domain: D,
            localpart,
            mailbox: "INBOX",
        };
        init_account(root, D, "other").unwrap();
        imap_state::transfer_messages_between_accounts(
            root,
            mailbox(L),
            &[1, 2],
            mailbox("other"),
            true,
            |_| true,
        )
        .unwrap();
    });
    let copies = OPERATIONS.iter().filter(|(name, ..)| name.contains("copy"));
    for (name, _, operation) in copies.chain([&across]) {
        let td = seeded();
        let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
        let (log, root) = (seen.clone(), td.path().to_path_buf());
        hooks::set(move |at| {
            if at == "copies:synced" {
                // Takes the write lock.
                deliver_message(&root, D, L, b"meanwhile").unwrap();
            }
            if at == "copies:synced" || at == "change:begun" {
                log.borrow_mut().push(at.to_string());
            }
        });
        operation(td.path());
        hooks::clear();
        assert_eq!(
            seen.borrow()[..2],
            ["copies:synced", "change:begun"],
            "{name}"
        );
        for folder in ["INBOX", "Archive"] {
            let left = fs::read_dir(dir(td.path(), folder).join("tmp")).unwrap();
            assert_eq!(left.count(), 0, "{name}");
        }
        assert_consistent(td.path());
    }
}

/// Run `during` once copies are on disk, before the write lock is taken.
fn copying<T>(mut during: impl FnMut() + 'static, copy: impl FnOnce() -> T) -> T {
    hooks::set(move |at| {
        if at == "copies:synced" {
            during();
        }
    });
    let result = copy();
    hooks::clear();
    result
}

fn assert_nothing_copied(root: &Path) {
    assert!(bodies(root, "Archive").is_empty());
    assert_eq!(count_files(&dir(root, "Archive").join("tmp")), 0);
    assert_consistent(root);
}

fn count_files(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().count()
}

/// The copies are of messages of the folder that was there first. Its UIDs
/// mean other messages in the one that took its place.
#[test]
fn a_copy_is_refused_once_its_folder_is_replaced() {
    type Replace = fn(&Path);
    let replacements: [(&str, Replace); 4] = [
        ("an empty folder", |root| {
            imap_state::delete_folder(root, D, L, "Projects").unwrap();
            imap_state::create_folder(root, D, L, "Projects").unwrap();
        }),
        ("another folder", |root| {
            imap_state::delete_folder(root, D, L, "Projects").unwrap();
            imap_state::create_folder(root, D, L, "Projects").unwrap();
            append_message(root, D, L, "Projects", b"other", vec![]).unwrap();
        }),
        // An account restored from a backup keeps its UIDVALIDITY.
        ("another folder with the same UIDVALIDITY", |root| {
            db(root)
                .execute_batch(
                    "PRAGMA foreign_keys = OFF;
                     UPDATE messages SET folder_id = 999
                     WHERE folder_id = (SELECT id FROM folders WHERE name = 'Projects');
                     UPDATE folders SET id = 999, message_count = 1, unseen_count = 1,
                                        total_size = 5
                     WHERE name = 'Projects';",
                )
                .unwrap();
        }),
        ("another message with the same UID", |root| {
            let (_, messages) = load_folder(root, D, L, "Projects").unwrap();
            let path = &messages[0].path;
            fs::rename(path, path.with_file_name("other")).unwrap();
            db(root)
                .execute(
                    "UPDATE messages SET filename = 'other' WHERE filename = ?1",
                    [path.file_name().unwrap().to_str().unwrap()],
                )
                .unwrap();
        }),
    ];
    for (what, replace) in replacements {
        let td = account();
        let root = td.path();
        imap_state::create_folder(root, D, L, "Projects").unwrap();
        let (_, uid) = append_message(root, D, L, "Projects", b"first", vec![]).unwrap();
        let (home, mut replaced) = (root.to_path_buf(), false);
        let during = move || {
            if !std::mem::replace(&mut replaced, true) {
                replace(&home);
            }
        };
        let result = copying(during, || {
            transfer_messages_by_uid(root, D, L, "Projects", &[uid], "Archive", false)
        });
        assert!(
            result.is_err_and(|error| error.is::<imap_state::FolderReplaced>()),
            "{what}"
        );
        assert_nothing_copied(root);
    }
}

#[test]
fn a_move_to_another_account_deletes_only_what_it_copied() {
    let td = account();
    let root = td.path();
    init_account(root, D, "other").unwrap();
    imap_state::create_folder(root, D, L, "Projects").unwrap();
    let (_, uid) = append_message(root, D, L, "Projects", b"first", vec![]).unwrap();
    let home = root.to_path_buf();
    let during = move || {
        imap_state::delete_folder(&home, D, L, "Projects").unwrap();
        imap_state::create_folder(&home, D, L, "Projects").unwrap();
        let (_, again) = append_message(&home, D, L, "Projects", b"other", vec![]).unwrap();
        assert_eq!(again, uid);
    };
    let mailbox = |localpart, mailbox| imap_state::MailboxRef {
        domain: D,
        localpart,
        mailbox,
    };
    let (from, to) = (mailbox(L, "Projects"), mailbox("other", "INBOX"));
    let result = copying(during, || {
        imap_state::transfer_messages_between_accounts(root, from, &[uid], to, true, |_| true)
    });
    assert!(result.is_err());
    assert_eq!(bodies(root, "Projects"), BTreeSet::from(["other".into()]));
}

/// The content and size of the only message in Archive, and its size in the
/// index before anything had a reason to look at the file.
fn archived(root: &Path) -> (String, i64) {
    let size = db(root)
        .query_row(
            "SELECT size FROM messages
             WHERE folder_id = (SELECT id FROM folders WHERE name = 'Archive')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let bodies = bodies(root, "Archive");
    assert_eq!(bodies.len(), 1);
    (bodies.into_iter().next().unwrap(), size)
}

#[test]
fn a_copy_is_of_the_file_as_it_is_when_it_is_indexed() {
    // Longer, and the same size.
    for content in ["a longer message than before", "MESSAGE 1"] {
        // While it is copied, and before that, unnoticed by the index.
        for before in [false, true] {
            let td = seeded();
            let root = td.path();
            settle(root);
            let path = load_folder(root, D, L, "INBOX").unwrap().1.remove(0).path;
            let mut rounds = 0;
            if before {
                fs::write(&path, content).unwrap();
            }
            let during = move || {
                rounds += 1;
                if rounds == 1 && !before {
                    fs::write(&path, content).unwrap();
                }
            };
            let copied = copying(during, || {
                transfer_messages_by_uid(root, D, L, "INBOX", &[1], "Archive", false).unwrap()
            });
            assert_eq!(copied.len(), 1);
            assert_eq!(archived(root), (content.to_string(), content.len() as i64));
            assert_eq!(count_files(&dir(root, "Archive").join("tmp")), 0);
        }
    }
}

#[test]
fn only_messages_that_changed_are_copied_again() {
    let td = seeded();
    let root = td.path();
    let (_, messages) = load_folder(root, D, L, "INBOX").unwrap();
    let (home, seen) = (root.to_path_buf(), Rc::new(Cell::new(0)));
    let rounds = seen.clone();
    let during = move || {
        rounds.set(rounds.get() + 1);
        // The other two wait from the first round on.
        assert_eq!(count_files(&dir(&home, "Archive").join("tmp")), 3);
        match rounds.get() {
            1 => fs::write(&messages[0].path, "changed").unwrap(),
            // Expunged messages are skipped.
            2 => drop(delete_messages_by_uid(&home, D, L, "INBOX", &[2]).unwrap()),
            _ => panic!("copied again for nothing"),
        }
    };
    let copied = copying(during, || {
        transfer_messages_by_uid(root, D, L, "INBOX", &[1, 2, 3], "Archive", false).unwrap()
    });
    assert_eq!(seen.get(), 2);
    assert_eq!(
        copied.iter().map(|(uid, _)| *uid).collect::<Vec<_>>(),
        [1, 3]
    );
    let expected = ["changed", "message 3"].map(String::from);
    assert_eq!(bodies(root, "Archive"), BTreeSet::from(expected));
    assert_eq!(count_files(&dir(root, "Archive").join("tmp")), 0);
}

#[test]
fn a_message_that_keeps_changing_is_not_copied() {
    let td = seeded();
    let root = td.path();
    let path = load_folder(root, D, L, "INBOX").unwrap().1.remove(0).path;
    let mut rounds = 0;
    let during = move || {
        rounds += 1;
        assert!(rounds < 100, "never gives up");
        fs::write(&path, "x".repeat(20 + rounds)).unwrap();
    };
    let result = copying(during, || {
        transfer_messages_by_uid(root, D, L, "INBOX", &[1, 2], "Archive", false)
    });
    assert!(result.is_err());
    assert_nothing_copied(root);
}

/// As long as a file name can be, so there is no room for a suffix.
#[test]
fn messages_with_long_names_can_be_copied_and_deleted() {
    let td = account();
    let root = td.path();
    init_account(root, D, "other").unwrap();
    let name = "n".repeat(255);
    let path = dir(root, "INBOX").join("new").join(&name);
    fs::write(path, "long").unwrap();
    let uid = load_folder(root, D, L, "INBOX").unwrap().1[0].uid;
    let copy = copy_message_by_uid(root, D, L, "INBOX", uid, "Archive").unwrap();
    assert!(copy.is_some());
    assert_eq!(archived(root), ("long".to_string(), 4));
    let mailbox = |localpart| imap_state::MailboxRef {
        domain: D,
        localpart,
        mailbox: "INBOX",
    };
    let across = imap_state::transfer_messages_between_accounts(
        root,
        mailbox(L),
        &[uid],
        mailbox("other"),
        true,
        |_| true,
    );
    assert_eq!(across.unwrap().len(), 1);
    assert_consistent(root);
}

#[test]
fn a_steady_stream_of_deliveries_does_not_hide_a_file() {
    let td = seeded();
    settle(td.path());
    let root = td.path().to_path_buf();
    let mut dropped = false;
    hooks::set(move |at| {
        if at == "change:made" && !std::mem::replace(&mut dropped, true) {
            drop_file(&root, "INBOX", "foreign");
        }
    });
    let indexed = |root: &Path| -> bool {
        db(root)
            .prepare("SELECT 1 FROM messages WHERE filename = 'foreign'")
            .unwrap()
            .exists([])
            .unwrap()
    };
    let before = scans(td.path(), "INBOX");
    let mut waited = 0;
    loop {
        deliver_message(td.path(), D, L, b"steady").unwrap();
        if indexed(td.path()) {
            break;
        }
        hooks::advance_clock_ms(1_000);
        waited += 1_000;
        assert!(waited <= RECHECK_MS + 1_000, "still hidden");
    }
    hooks::clear();
    assert_eq!(scans(td.path(), "INBOX"), before + 1);
    assert_consistent(td.path());
}

#[test]
fn a_file_dropped_during_a_scan_is_found_by_the_next() {
    for coarse in [false, true] {
        for point in ["scan:stamped", "scan:listed"] {
            std::thread::spawn(move || {
                if coarse {
                    hooks::use_coarse_stamps();
                }
                let td = seeded();
                settle(td.path());
                hooks::advance_clock_ms(-hooks::clock_offset_ms());
                drop_file(td.path(), "INBOX", "first");
                // With coarse stamps the first file may look like the seeding.
                let forced = db(td.path());
                forced
                    .execute("UPDATE folders SET new_generation = 0", [])
                    .unwrap();
                let root = td.path().to_path_buf();
                let mut dropped = false;
                hooks::set(move |at| {
                    if at == point && !std::mem::replace(&mut dropped, true) {
                        drop_file(&root, "INBOX", "second");
                    }
                });
                assert!(bodies(td.path(), "INBOX").contains("Subject: first\r\n\r\n"));
                hooks::clear();
                hooks::advance_clock_ms(2 * SETTLE_MS);
                assert!(bodies(td.path(), "INBOX").contains("Subject: second\r\n\r\n"));
                assert_consistent(td.path());
            })
            .join()
            .unwrap_or_else(|_| panic!("{point}, coarse: {coarse}"));
        }
    }
}

#[test]
fn a_quiet_folder_is_rechecked_and_then_left_alone() {
    let td = seeded();
    settle(td.path());
    let start = scans(td.path(), "INBOX");
    deliver_message(td.path(), D, L, b"one").unwrap();
    for _ in 0..5 {
        load_all(td.path());
    }
    assert_eq!(scans(td.path(), "INBOX"), start);
    for _ in 0..5 {
        hooks::advance_clock_ms(RECHECK_MS);
        load_all(td.path());
    }
    // Once for the delivery, and once more to confirm that listing.
    assert_eq!(scans(td.path(), "INBOX"), start + 2);
}

#[test]
fn a_clock_set_back_does_not_put_off_a_recheck() {
    let td = seeded();
    hooks::advance_clock_ms(100 * RECHECK_MS);
    deliver_message(td.path(), D, L, b"one").unwrap();
    let before = scans(td.path(), "INBOX");
    hooks::advance_clock_ms(-50 * RECHECK_MS);
    load_all(td.path());
    assert_eq!(scans(td.path(), "INBOX"), before + 1);
}

#[test]
fn a_scan_touches_only_what_changed() {
    let td = seeded();
    let inbox = dir(td.path(), "INBOX");
    set_uid_flags(td.path(), D, L, "INBOX", 1, vec!["\\Seen".into()]).unwrap();
    let (before, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
    let conn = db(td.path());
    conn.execute_batch(
        "CREATE TABLE touched(uid INTEGER);
         CREATE TRIGGER touch AFTER UPDATE ON messages
         BEGIN INSERT INTO touched VALUES (OLD.uid); END;",
    )
    .unwrap();

    // Another client moves one message to `cur` and rewrites another.
    let name = |uid: usize| messages[uid - 1].path.file_name().unwrap().to_owned();
    fs::rename(
        inbox.join("new").join(name(2)),
        inbox.join("cur").join(name(2)),
    )
    .unwrap();
    fs::write(inbox.join("tmp/x"), b"rewritten with another size").unwrap();
    fs::rename(inbox.join("tmp/x"), inbox.join("new").join(name(3))).unwrap();

    let (after, now) = load_folder(td.path(), D, L, "INBOX").unwrap();
    let touched = conn
        .prepare("SELECT uid FROM touched ORDER BY uid")
        .unwrap()
        .query_map([], |row| row.get::<_, i64>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(touched, [2, 3]);
    assert_eq!(now[0], messages[0]);
    assert!(now[1].path.starts_with(inbox.join("cur")));
    assert_eq!(now[2].size, 27);
    // No MODSEQ tells a session about this; the layout does.
    assert_eq!(after.highest_modseq, before.highest_modseq);
    assert_ne!(after.layout, before.layout);
    assert_consistent(td.path());
}

#[test]
fn a_large_import_lets_other_writers_in_and_survives_a_stop() {
    let td = seeded();
    for index in 0..6 {
        drop_file(td.path(), "INBOX", &format!("file-{index}"));
    }
    let conn = imap_state::open_account(td.path(), D, L).unwrap();
    // Each step has time for one message, and between two steps the lock is
    // free for longer than a waiting writer sleeps.
    let root = td.path().to_path_buf();
    let writer = std::thread::spawn(move || {
        let (_, uid) = append_message(&root, D, L, "Archive", b"meanwhile", vec![]).unwrap();
        uid
    });
    reconcile_in_slices(&conn, &dir(td.path(), "INBOX"), "INBOX", Duration::ZERO).unwrap();
    writer.join().unwrap();
    let (_, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
    let mut numbered = messages
        .iter()
        .filter(|message| message.uid > 3)
        .map(|message| (message.uid, message.path.file_name().unwrap().to_owned()))
        .collect::<Vec<_>>();
    numbered.sort();
    assert_eq!(
        numbered,
        (0..6)
            .map(|index| (index + 4, format!("file-{index}").into()))
            .collect::<Vec<_>>()
    );
    load_all(td.path());
    assert_consistent(td.path());
}

#[test]
fn the_token_changes_with_everything_a_session_shows() {
    let td = seeded();
    let root = td.path();
    let inbox = dir(root, "INBOX");
    let token = || current_token(root, D, L, "INBOX").unwrap();
    let start = token().unwrap();
    assert_eq!(token().unwrap(), start);
    let (folder, _) = load_folder(root, D, L, "INBOX").unwrap();
    assert_eq!(
        (start.uidnext, start.highest_modseq, start.layout),
        (folder.uidnext, folder.highest_modseq, folder.layout)
    );

    let mut last = start;
    let mut changed = |what: &str| {
        let next = token().unwrap_or_else(|| panic!("{what}: needs a scan"));
        assert_ne!(next, last, "{what}");
        last = next;
    };
    set_uid_flags(root, D, L, "INBOX", 1, vec!["\\Seen".into()]).unwrap();
    changed("flags");
    append_message(root, D, L, "INBOX", b"x", vec![]).unwrap();
    changed("append");
    delete_messages_by_uid(root, D, L, "INBOX", &[2]).unwrap();
    changed("expunge");
    deliver_message(root, D, L, b"y").unwrap();
    changed("delivery");
    assert!(token().unwrap().recent);
    imap_state::claim_recent_uids(root, D, L, "INBOX").unwrap();
    changed("claim");
    let file = |subdir: &str| {
        fs::read_dir(inbox.join(subdir))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
    };
    let moved = file("new");
    fs::rename(moved.path(), inbox.join("cur").join(moved.file_name())).unwrap();
    // Another program's change: unknown until something scans.
    assert_eq!(token(), None);
    load_folder(root, D, L, "INBOX").unwrap();
    changed("file moved to cur");
    db(root)
        .execute(
            "UPDATE folders SET uidvalidity = uidvalidity % 4294967295 + 1 WHERE name = 'INBOX'",
            [],
        )
        .unwrap();
    changed("uidvalidity");

    // A folder that is renamed, deleted or replaced by one of the same name.
    let token = |name: &str| current_token(root, D, L, name).unwrap();
    create_folder_with_special_use(root, D, L, "Work", None).unwrap();
    load_folder(root, D, L, "Work").unwrap();
    let work = token("Work").unwrap();
    imap_state::rename_folder(root, D, L, "Work", "Play").unwrap();
    assert_eq!(token("Work"), None);
    assert_eq!(token("Play").unwrap(), work);
    imap_state::delete_folder(root, D, L, "Play").unwrap();
    assert_eq!(token("Play"), None);
    create_folder_with_special_use(root, D, L, "Play", None).unwrap();
    load_folder(root, D, L, "Play").unwrap();
    assert_ne!(token("Play").unwrap(), work);
}

#[test]
fn polling_does_not_wait_for_a_writer() {
    let td = seeded();
    let conn = db(td.path());
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    assert!(current_token(td.path(), D, L, "INBOX").unwrap().is_some());
    load_folder(td.path(), D, L, "INBOX").unwrap();
    assert!(
        imap_state::claim_recent_uids(td.path(), D, L, "INBOX")
            .unwrap()
            .is_empty()
    );
    // Waiting would take the whole busy timeout, 5 seconds.
    assert!(started.elapsed() < Duration::from_secs(4));
    conn.execute_batch("ROLLBACK").unwrap();
}

// ---------------------------------------------------------------------------
// Other processes

/// Run `role` of [`child`] in a process of its own.
fn spawn(role: &str, root: &Path, argument: &str) -> Child {
    // This very program, even when its file was replaced by a new build.
    let program = if cfg!(target_os = "linux") {
        PathBuf::from("/proc/self/exe")
    } else {
        std::env::current_exe().unwrap()
    };
    let mut command = Command::new(program);
    if matches!(role, "session" | "poll") {
        // Shorter than a restore keeps the old database locked.
        command.env("RMAIL_TEST_BUSY_MS", "200");
    }
    if role == "crash" {
        // Several at once take turns, and on a busy machine the last one gets
        // its turn late. A lock that is never released still fails.
        command.env("RMAIL_TEST_BUSY_MS", "60000");
    }
    command
        .args([
            "--exact",
            "folder_sync::tests::child",
            "--ignored",
            "--nocapture",
        ])
        .env("RMAIL_TEST_ROLE", role)
        .env("RMAIL_TEST_ROOT", root)
        .env("RMAIL_TEST_ARGUMENT", argument)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn assert_finished(child: Child) {
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Wait for a child that a hook kills.
fn assert_killed(child: Child, context: &str) {
    use std::os::unix::process::ExitStatusExt;
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGKILL),
        "{context}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "runs in the processes that other tests start"]
fn child() {
    let Ok(role) = std::env::var("RMAIL_TEST_ROLE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("RMAIL_TEST_ROOT").unwrap());
    let argument = std::env::var("RMAIL_TEST_ARGUMENT").unwrap();
    match role.as_str() {
        "work" => work(&root, argument.parse().unwrap()),
        "drop" => {
            for index in 0..60 {
                let folder = ["INBOX", "Archive"][index % 2];
                drop_file(&root, folder, &format!("foreign-{argument}-{index}"));
                std::thread::sleep(Duration::from_millis(3));
            }
        }
        "session" => session(&root, &argument),
        "poll" => {
            // This goes when the test fails; the root may be made again here.
            while root.join("polled").exists() && !root.join("stop").exists() {
                // Fails while the account is replaced.
                let _ = load_folder(&root.join("mail"), D, L, "INBOX");
            }
        }
        "crash" => {
            let (operation, point, skip) = {
                let mut parts = argument.split('/');
                let mut next = || parts.next().unwrap().to_string();
                (next(), next(), next().parse::<usize>().unwrap())
            };
            let mut seen = 0;
            hooks::set(move |at| {
                if at == point {
                    if seen == skip {
                        // No unwinding and no clean-up, and unlike `abort` no
                        // core dump on the machine that runs the tests.
                        // SAFETY: signals this process only.
                        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
                    }
                    seen += 1;
                }
            });
            match operation.as_str() {
                "open" => load_all(&root),
                "import" => {
                    let conn = imap_state::open_account(&root, D, L).unwrap();
                    reconcile_in_slices(&conn, &dir(&root, "INBOX"), "INBOX", Duration::ZERO)
                        .unwrap();
                }
                name => {
                    let (_, _, run) = OPERATIONS.iter().find(|entry| entry.0 == name).unwrap();
                    run(&root);
                }
            }
        }
        other => panic!("unknown role {other}"),
    }
}

/// Use the account in `<root>/mail` until there is a file `<root>/stop`, and
/// note every message whose delivery succeeded.
fn session(root: &Path, name: &str) {
    use std::io::Write;
    let mail = root.join("mail");
    let record = root.join(format!("accepted-{name}"));
    let mut accepted = fs::File::create(&record).unwrap();
    for round in 0.. {
        // The record goes with everything else when the test fails.
        if root.join("stop").exists() || !record.exists() {
            break;
        }
        // A command may fail when the account is replaced under it.
        for folder in ["INBOX", "Archive"] {
            let _ = load_folder(&mail, D, L, folder);
        }
        let body = format!("session {name} round {round}");
        if deliver_message(&mail, D, L, body.as_bytes()).is_ok() {
            writeln!(accepted, "{body}").unwrap();
        }
    }
}

/// One of several processes that change the same two folders at once. It
/// checks what it was promised: the UID a delivery returned stays that
/// message's until this process itself moves or expunges it.
fn work(root: &Path, worker: usize) {
    let mut kept = Vec::new();
    for round in 0..25 {
        let body = format!("worker {worker} round {round}");
        let folder = ["INBOX", "Archive"][round % 2];
        let other = ["Archive", "INBOX"][round % 2];
        let (_, uid) = deliver_message_to(root, D, L, folder, body.as_bytes(), vec![]).unwrap();
        match round % 5 {
            0 => {
                let moved = move_message_by_uid(root, D, L, folder, uid, other).unwrap();
                kept.push((other, moved.expect("own message is gone"), body));
            }
            1 => {
                delete_messages_by_uid(root, D, L, folder, &[uid]).unwrap();
            }
            2 => {
                let copy = copy_message_by_uid(root, D, L, folder, uid, other).unwrap();
                kept.push((other, copy.expect("own message is gone"), body.clone()));
                kept.push((folder, uid, body));
            }
            3 => {
                set_uid_flags(root, D, L, folder, uid, vec!["\\Seen".into()]).unwrap();
                kept.push((folder, uid, body));
            }
            _ => kept.push((folder, uid, body)),
        }
        load_folder(root, D, L, folder).unwrap();
    }
    for (folder, uid, body) in kept {
        let (_, messages) = load_folder(root, D, L, folder).unwrap();
        let message = messages
            .iter()
            .find(|message| message.uid == uid)
            .unwrap_or_else(|| panic!("{folder} UID {uid} ({body}) is gone"));
        assert_eq!(fs::read_to_string(&message.path).unwrap(), body);
    }
}

#[test]
fn processes_and_other_programs_share_a_mailbox() {
    let td = account();
    let mut children = (0..4)
        .map(|worker| spawn("work", td.path(), &worker.to_string()))
        .collect::<Vec<_>>();
    children.extend((0..2).map(|dropper| spawn("drop", td.path(), &dropper.to_string())));
    children.into_iter().for_each(assert_finished);
    hooks::advance_clock_ms(RECHECK_MS);
    load_all(td.path());
    assert_consistent(td.path());

    let conn = db(td.path());
    let foreign = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    assert_eq!(
        foreign("SELECT COUNT(*) FROM messages WHERE filename LIKE 'foreign-%'"),
        120
    );
    // None was expunged and imported again under a new UID: the only gaps in
    // the UIDs are the workers' own moves and expunges (5 of each per worker).
    assert_eq!(foreign("SELECT COUNT(*) FROM expunges"), 4 * 10);
    assert_eq!(
        foreign("SELECT COUNT(*) FROM messages") + foreign("SELECT COUNT(*) FROM expunges"),
        foreign("SELECT SUM(uidnext - 1) FROM folders")
    );
}

/// Kill a process at every interesting point of every operation. The next
/// one must find an index that matches the files, and no message lost.
#[test]
fn a_crash_at_any_point_leaves_nothing_behind_that_is_not_repaired() {
    let mut children = Vec::new();
    for (name, folders, _) in OPERATIONS {
        for point in ["change:begun", "change:made", "change:recorded"] {
            for skip in 0..folders.len() {
                let td = seeded();
                let argument = format!("{name}/{point}/{skip}");
                let child = spawn("crash", td.path(), &argument);
                children.push((td, argument, child));
            }
        }
        // Two dozen processes at a time are enough for a shared machine.
        if children.len() >= 12 {
            check_crashed(&mut children);
        }
    }
    check_crashed(&mut children);
}

fn check_crashed(children: &mut Vec<(tempfile::TempDir, String, Child)>) {
    for (td, argument, child) in children.drain(..) {
        assert_killed(child, &argument);
        // The recheck is due at the latest; most cases need no waiting.
        hooks::advance_clock_ms(RECHECK_MS);
        load_all(td.path());
        assert_consistent(td.path());
        let mut all = bodies(td.path(), "INBOX");
        all.extend(bodies(td.path(), "Archive"));
        let expected: &[&str] = if argument.starts_with("expunge") {
            &["message 3"]
        } else if argument.starts_with("replace") {
            &["message 2", "message 3"]
        } else {
            &["message 1", "message 2", "message 3"]
        };
        for body in expected {
            assert!(all.contains(*body), "{argument}: {body} is lost");
        }
        // The account still works, and a new message is not confused with
        // what the crash left.
        let (_, uid) = append_message(td.path(), D, L, "INBOX", b"after", vec![]).unwrap();
        let (_, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
        let message = messages.iter().find(|message| message.uid == uid).unwrap();
        assert_eq!(fs::read(&message.path).unwrap(), b"after");
        assert_consistent(td.path());
    }
}

#[test]
fn a_delivery_that_was_committed_survives_a_crash() {
    let td = seeded();
    assert_killed(spawn("crash", td.path(), "deliver/append:committed/0"), "");
    let (_, messages) = load_folder(td.path(), D, L, "INBOX").unwrap();
    let last = messages.iter().max_by_key(|message| message.uid).unwrap();
    assert_eq!(
        (last.uid, fs::read(&last.path).unwrap()),
        (4, b"own".to_vec())
    );
    assert_consistent(td.path());
}

#[test]
fn an_interrupted_import_continues_where_it_stopped() {
    let td = seeded();
    for index in 0..5 {
        drop_file(td.path(), "INBOX", &format!("file-{index}"));
    }
    // Killed after the second step, one message each.
    assert_killed(spawn("crash", td.path(), "import/import:step/1"), "");
    let uids = || {
        db(td.path())
            .prepare("SELECT filename, uid FROM messages WHERE filename LIKE 'file-%' ORDER BY uid")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let before = uids();
    assert_eq!(before, [("file-0".into(), 4), ("file-1".into(), 5)]);
    load_all(td.path());
    let after = uids();
    assert_eq!(after.len(), 5);
    assert_eq!(after[..2], before);
    assert_consistent(td.path());
}

// ---------------------------------------------------------------------------
// Opening an account

/// An account as schema version 2 left it, with the message files.
fn old_account() -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    let root = account_maildir(td.path(), D, L);
    ensure_maildir(&root).unwrap();
    for (index, size) in [4098, 4104, 4097].into_iter().enumerate() {
        fs::write(
            root.join("new").join(format!("{index:012}.bench")),
            vec![b'x'; size],
        )
        .unwrap();
    }
    db(td.path())
        .execute_batch(include_str!("testdata/account_schema_v2.sql"))
        .unwrap();
    td
}

/// Tables, columns, indexes and triggers, however they came about and however
/// their SQL is indented.
pub(crate) fn schema(root: &Path) -> BTreeSet<String> {
    db(root)
        .prepare(
            "SELECT m.type || ' ' || m.name || ' ' ||
                 CASE m.type WHEN 'table' THEN '' ELSE COALESCE(m.sql, '') END
             FROM sqlite_master m
             UNION ALL
             SELECT 'column ' || m.name || '.' || c.name || ' ' || c.type || ' '
                 || c.\"notnull\" || ' ' || COALESCE(c.dflt_value, '-') || ' ' || c.pk
             FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table'",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|line| {
            let line = line.unwrap();
            line.split_whitespace().collect::<Vec<_>>().join(" ")
        })
        .collect()
}

fn assert_upgraded(root: &Path) {
    let (folder, messages) = load_folder(root, D, L, "INBOX").unwrap();
    assert_eq!(folder.uidvalidity, 1_009_911_588);
    assert_eq!(folder.mailbox_id, "F3ec38156c614b6be7acd138a");
    assert_eq!(
        messages
            .iter()
            .map(|message| (message.uid, message.email_id.as_str()))
            .collect::<Vec<_>>(),
        [
            (1, "Mc79dd2a15e935add88429446"),
            (2, "Meebd8ab2b9bdcda0c4ce501b"),
            (3, "Ma068e3985462d30b5b13ad4d")
        ]
    );
    assert!(messages.iter().all(|message| message.flags == ["\\Seen"]));
    assert_eq!(
        imap_state::storage_quota(root, D, L).unwrap(),
        (4098 + 4104 + 4097, None)
    );
    load_all(root);
    assert_consistent(root);
}

#[test]
fn an_account_from_the_previous_schema_is_upgraded() {
    let td = old_account();
    assert_upgraded(td.path());
    let fresh = account();
    assert_eq!(schema(td.path()), schema(fresh.path()));
}

/// Version 3 existed only while this was developed, and lacked a column.
#[test]
fn an_account_from_schema_version_3_is_upgraded() {
    let td = seeded();
    db(td.path())
        .execute_batch(
            "ALTER TABLE folders DROP COLUMN listed; UPDATE schema_version SET version = 3;",
        )
        .unwrap();
    load_all(td.path());
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_eq!(bodies(td.path(), "INBOX").len(), 3);
    assert_consistent(td.path());
}

/// Version 4 could not leave a calendar out of free-busy.
#[test]
fn processes_that_open_an_account_from_schema_version_4_upgrade_it_once() {
    let td = seeded();
    db(td.path())
        .execute_batch(
            "ALTER TABLE dav_collections DROP COLUMN transp;
             UPDATE schema_version SET version = 4;",
        )
        .unwrap();
    let children = (0..6)
        .map(|_| spawn("crash", td.path(), "open/never/0"))
        .collect::<Vec<_>>();
    children.into_iter().for_each(assert_finished);
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_eq!(bodies(td.path(), "INBOX").len(), 3);
    assert_consistent(td.path());
}

#[test]
fn an_upgrade_that_crashes_starts_over() {
    let td = old_account();
    let before = schema(td.path());
    assert_killed(spawn("crash", td.path(), "open/schema:changed/0"), "");
    assert_eq!(schema(td.path()), before);
    assert_upgraded(td.path());
}

#[test]
fn processes_that_open_an_old_account_at_once_upgrade_it_once() {
    let td = old_account();
    let children = (0..6)
        .map(|_| spawn("crash", td.path(), "open/never/0"))
        .collect::<Vec<_>>();
    children.into_iter().for_each(assert_finished);
    assert_upgraded(td.path());
}

#[test]
fn an_account_upgraded_by_a_newer_version_is_left_alone() {
    let td = seeded();
    db(td.path())
        .execute_batch(
            "UPDATE schema_version SET version = 1000;
             DROP TRIGGER usage_message_inserted;",
        )
        .unwrap();
    load_all(td.path());
    let kept: bool = db(td.path())
        .prepare(
            "SELECT 1 FROM sqlite_master WHERE name = 'usage_message_inserted'
             UNION ALL SELECT 1 FROM schema_version WHERE version != 1000",
        )
        .unwrap()
        .exists([])
        .unwrap();
    assert!(!kept);
}

pub(crate) fn make_version_5(root: &Path) {
    make_version_7(root);
    let conn = db(root);
    conn.execute_batch(
        "DROP TABLE dav_sent;
         DROP TRIGGER totals_message_inserted;
         DROP TRIGGER totals_message_deleted;
         DROP TRIGGER totals_message_changed;
         DROP INDEX idx_messages_folder_date;
         DROP INDEX idx_messages_unseen;
         DROP INDEX idx_messages_email;
         DROP INDEX idx_jmap_emails_received;
         DROP INDEX idx_jmap_changes_destroyed;
         CREATE INDEX idx_messages_email_id ON messages(email_id);
         ALTER TABLE folders DROP COLUMN message_count;
         ALTER TABLE folders DROP COLUMN unseen_count;
         ALTER TABLE folders DROP COLUMN deleted_count;
         ALTER TABLE folders DROP COLUMN deleted_size;
         ALTER TABLE folders DROP COLUMN total_size;
         UPDATE schema_version SET version = 5;",
    )
    .unwrap();
    // Exactly the schema that version had.
    assert_eq!(fingerprint(root), 13_382_849_443_677_565_102);
}

/// Version 7 knew no conversations.
pub(crate) fn make_version_7(root: &Path) {
    db(root)
        .execute_batch(
            "DROP TRIGGER conversation_message_copied;
             DROP TRIGGER conversation_message_sorted;
             DROP TRIGGER conversation_message_deleted;
             DROP INDEX idx_messages_leading;
             DROP INDEX idx_messages_unsorted;
             DROP INDEX idx_messages_conversation;
             ALTER TABLE messages DROP COLUMN leads;
             ALTER TABLE messages DROP COLUMN conversation_id;
             DROP TABLE conversations;
             DROP TABLE conversation_threads;
             ALTER TABLE jmap_emails DROP COLUMN unclaimed;
             DELETE FROM compose_prefs WHERE key = 'conversations';
             UPDATE schema_version SET version = 7;",
        )
        .unwrap();
    // Exactly the schema that version had.
    assert_eq!(fingerprint(root), 4_157_065_100_430_583_995);
}

/// Version 5 had no totals in its folders, and no indexes for lists.
#[test]
fn an_account_from_schema_version_5_is_upgraded() {
    let td = seeded();
    let summaries = || imap_state::list_folder_summaries(td.path(), D, L).unwrap();
    let before = summaries();
    make_version_5(td.path());
    assert_eq!(summaries(), before);
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_consistent(td.path());

    // The version before keeps working on it, and the totals with it.
    let conn = db(td.path());
    conn.execute_batch(
        "INSERT INTO messages(folder_id, filename, subdir, uid, flags, size, internaldate,
                              save_date, modseq, recent)
             SELECT id, 'older', 'cur', uidnext, '[]', 7, 0, 0, highest_modseq + 1, 0
             FROM folders WHERE name = 'INBOX';
         UPDATE messages SET flags = '[\"\\\\Seen\"]' WHERE uid = 1;
         DELETE FROM messages WHERE uid = 2;",
    )
    .unwrap();
    crate::folder_view::tests::assert_totals(&conn);
}

/// Version 6 did not number the scheduling messages an account sends.
#[test]
fn an_account_from_schema_version_6_is_upgraded() {
    let td = seeded();
    make_version_7(td.path());
    db(td.path())
        .execute_batch("DROP TABLE dav_sent; UPDATE schema_version SET version = 6;")
        .unwrap();
    // Exactly the schema that version had.
    assert_eq!(fingerprint(td.path()), 10_461_366_441_607_026_742);
    let conn = crate::jmap::store::open(td.path(), D, L).unwrap();
    conn.execute_batch("SELECT number FROM dav_sent").unwrap();
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_eq!(bodies(td.path(), "INBOX").len(), 3);
}

/// Its messages are there, each by itself until somebody wants conversations,
/// and its owner goes on seeing messages.
#[test]
fn an_account_from_schema_version_7_is_upgraded() {
    let shown = |root| crate::compose_store::conversations_shown(root, D, L).unwrap();
    let td = seeded();
    assert!(shown(td.path()), "a new account");
    make_version_7(td.path());
    assert!(!shown(td.path()), "an old one");
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_eq!(bodies(td.path(), "INBOX").len(), 3);
    let at = (td.path(), D, L);
    let page = || crate::conversations::newest_conversations(at, "INBOX", false, 0, 9);
    let rows = page().unwrap().1.rows;
    assert!(rows.len() == 3 && rows.iter().all(|(_, conversation)| conversation.is_none()));
    crate::conversations::tests::sort_all(td.path(), D, L);
    assert!(
        page()
            .unwrap()
            .1
            .rows
            .iter()
            .all(|(_, conversation)| conversation.is_some())
    );

    // The version before keeps working on it.
    let conn = db(td.path());
    conn.execute_batch(
        "INSERT INTO messages(folder_id, filename, subdir, uid, flags, size, internaldate,
                              save_date, modseq, recent)
             SELECT id, 'older', 'cur', uidnext, '[]', 7, 0, 0, highest_modseq + 1, 0
             FROM folders WHERE name = 'INBOX';
         DELETE FROM messages WHERE uid = 2;",
    )
    .unwrap();
    crate::conversations::tests::assert_leading(&conn);
}

/// The indexes are made one by one after the rest of that upgrade.
#[test]
fn an_upgrade_that_crashes_between_indexes_is_finished() {
    let td = seeded();
    make_version_5(td.path());
    assert_killed(spawn("crash", td.path(), "open/schema:index/1"), "");
    let missing = &schema(account().path()) - &schema(td.path());
    assert_eq!(missing.len(), 5, "{missing:?}");
    assert!(missing.iter().all(|line| line.starts_with("index ")));
    let children = (0..6)
        .map(|_| spawn("crash", td.path(), "open/never/0"))
        .collect::<Vec<_>>();
    children.into_iter().for_each(assert_finished);
    assert_eq!(schema(td.path()), schema(account().path()));
    assert_eq!(bodies(td.path(), "INBOX").len(), 3);
    assert_consistent(td.path());
}

/// FNV-1a over the schema: stable across platforms and compiler versions.
fn fingerprint(root: &Path) -> u64 {
    schema(root)
        .iter()
        .flat_map(|line| line.bytes())
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        })
}

/// Accounts are upgraded only when their schema version is old. A change to
/// the schema without a new version would reach new accounts and no others.
#[test]
fn a_schema_change_needs_a_new_version() {
    let td = account();
    let fingerprint = fingerprint(td.path());
    let version: i64 = db(td.path())
        .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        (version, fingerprint),
        (8, 16_491_403_935_698_997_079),
        "the account schema changed: raise STATE_SCHEMA_VERSION in imap_state.rs, make sure the \
         migration handles accounts from the previous version, and update this fingerprint"
    );
}

#[test]
fn an_account_deleted_or_restored_while_open_is_opened_afresh() {
    let td = seeded();
    let backup = td.path().join("account.tar.zst");
    let mail = td.path().join("mail");
    fs::create_dir(&mail).unwrap();
    init_account(&mail, D, L).unwrap();
    append_message(&mail, D, L, "INBOX", b"before", vec![]).unwrap();
    let (original, _) = load_folder(&mail, D, L, "INBOX").unwrap();
    crate::backup::create_account(&mail, "user@example.test", &backup).unwrap();
    append_message(&mail, D, L, "INBOX", b"after the backup", vec![]).unwrap();

    // Deleted under a process with pooled connections, and created again.
    fs::remove_dir_all(mail.join(D)).unwrap();
    let (again, messages) = load_folder(&mail, D, L, "INBOX").unwrap();
    assert!(messages.is_empty());
    assert_ne!(again.mailbox_id, original.mailbox_id);
    assert!(state_db_path(&mail, D, L).is_file());
    append_message(&mail, D, L, "INBOX", b"second life", vec![]).unwrap();
    assert_eq!(bodies(&mail, "INBOX"), ["second life".to_string()].into());

    // Restored from a backup: its messages, UIDs and identity are back.
    crate::backup::restore_account(&backup, &mail, None, true).unwrap();
    let (restored, messages) = load_folder(&mail, D, L, "INBOX").unwrap();
    assert_eq!(restored.mailbox_id, original.mailbox_id);
    assert_eq!(messages.len(), 1);
    assert_eq!(bodies(&mail, "INBOX"), ["before".to_string()].into());
    append_message(&mail, D, L, "INBOX", b"and on", vec![]).unwrap();
    for folder in ["INBOX", "Archive"] {
        load_folder(&mail, D, L, folder).unwrap();
    }
    assert_consistent(&mail);
}

/// Move an account away and create it again while other processes poll it.
/// They have the old database open, and would delete the new one's journal
/// under a delivery if the old one was not locked.
#[test]
fn an_account_created_again_takes_deliveries_while_the_old_one_is_polled() {
    let rounds = std::env::var("RMAIL_TEST_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(20);
    let td = tempfile::tempdir().unwrap();
    let (mail, removed) = (td.path().join("mail"), td.path().join("removed"));
    init_account(&mail, D, L).unwrap();
    fs::create_dir(&removed).unwrap();
    fs::write(td.path().join("polled"), "").unwrap();
    let mut held = Vec::new();
    let children = (0..4)
        .map(|name| spawn("poll", td.path(), &name.to_string()))
        .collect::<Vec<_>>();
    {
        let _stop = Stop(td.path());
        for round in 0..rounds {
            let kept = removed.join(round.to_string());
            let maildir = account_maildir(&mail, D, L);
            crate::replace_dir::hold_writers(&maildir, &mut held).unwrap();
            fs::rename(mail.join(D).join(L), &kept).unwrap();
            init_account(&mail, D, L).unwrap_or_else(|error| panic!("round {round}: {error:?}"));
            let mut expected = BTreeSet::new();
            for index in 0..10 {
                let body = format!("round {round} message {index}");
                deliver_message(&mail, D, L, body.as_bytes())
                    .unwrap_or_else(|error| panic!("{body}: {error:?}"));
                expected.insert(body);
            }
            assert_eq!(bodies(&mail, "INBOX"), expected);
            assert_consistent(&mail);
        }
    }
    children.into_iter().for_each(assert_finished);
    drop(held);
    for round in 1..rounds {
        let kept = removed.join(round.to_string()).join("Maildir");
        assert_eq!(count_files(&kept.join("new")), 10, "round {round}");
        assert_intact(&kept);
    }
}

fn assert_intact(maildir: &Path) {
    let intact: String = Connection::open(maildir.join(imap_state::STATE_DB_FILENAME))
        .unwrap()
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(intact, "ok", "{}", maildir.display());
}

/// Stops the sessions whatever happens.
struct Stop<'a>(&'a Path);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        fs::write(self.0.join("stop"), "").unwrap();
    }
}

/// Restore an account again and again while other processes use it. A
/// database created or written to by one of them must never take the place of
/// the restored one. `RMAIL_TEST_ROUNDS` sets how often.
#[test]
fn an_account_in_use_is_restored_whole() {
    const MESSAGES: u64 = 40;
    let rounds = std::env::var("RMAIL_TEST_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(6);
    let td = tempfile::tempdir().unwrap();
    let (mail, backup) = (td.path().join("mail"), td.path().join("account.tar.zst"));
    init_account(&mail, D, L).unwrap();
    for folder in ["INBOX", "Archive"] {
        for index in 0..MESSAGES {
            let body = format!("{folder} {index}");
            let flags = vec!["\\Seen".to_string()];
            append_message(&mail, D, L, folder, body.as_bytes(), flags).unwrap();
        }
    }
    let view = |folder: &str| {
        let (state, messages) = load_folder(&mail, D, L, folder).unwrap();
        let messages = messages
            .into_iter()
            .filter(|message| message.uid <= MESSAGES)
            .map(|message| {
                let body = fs::read_to_string(&message.path).unwrap();
                (message.uid, message.flags, message.email_id, body)
            })
            .collect::<Vec<_>>();
        (state.uidvalidity, state.mailbox_id, messages)
    };
    let before = (view("INBOX"), view("Archive"));
    assert_eq!(before.0.2.len(), MESSAGES as usize);
    let mut last = (before.0.0, before.1.0);
    crate::backup::create_account(&mail, "user@example.test", &backup).unwrap();

    let children = (0..4)
        .map(|name| spawn("session", td.path(), &name.to_string()))
        .collect::<Vec<_>>();
    {
        let _stop = Stop(td.path());
        for round in 0..rounds {
            // Every other time as on a file system that cannot swap.
            crate::replace_dir::tests::NO_EXCHANGE.with(|cell| cell.set(round % 2 == 1));
            crate::backup::restore_account(&backup, &mail, None, true).unwrap();
            // All as it was, except for the UIDVALIDITY.
            let now = (view("INBOX"), view("Archive"));
            assert!(now.0.0 > last.0 && now.1.0 > last.1, "round {round}");
            last = (now.0.0, now.1.0);
            assert_eq!((&now.0.1, &now.0.2), (&before.0.1, &before.0.2));
            assert_eq!((&now.1.1, &now.1.2), (&before.1.1, &before.1.2));
        }
    }
    children.into_iter().for_each(assert_finished);
    hooks::advance_clock_ms(RECHECK_MS);
    load_all(&mail);
    assert_consistent(&mail);
    let now = (view("INBOX"), view("Archive"));
    assert_eq!((now.0.0, now.1.0), last);
    assert_eq!((now.0.2, now.1.2), (before.0.2, before.1.2));

    // What was delivered is in the account or in one that was moved aside.
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(mail.join(D).join(L)).unwrap() {
        let maildir = entry.unwrap().path();
        let name = maildir.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(!crate::replace_dir::is_unfinished(&name), "{name}");
        assert_intact(&maildir);
        for subdir in ["new", "cur"] {
            for file in fs::read_dir(maildir.join(subdir)).into_iter().flatten() {
                found.insert(fs::read_to_string(file.unwrap().path()).unwrap());
            }
        }
    }
    let mut accepted = 0;
    for name in 0..4 {
        for body in fs::read_to_string(td.path().join(format!("accepted-{name}")))
            .unwrap()
            .lines()
        {
            accepted += 1;
            assert!(found.contains(body), "{body} is lost");
        }
    }
    println!("{rounds} restores, {accepted} messages accepted meanwhile");
    assert!(accepted > 0);
}

/// From before the tables of JMAP: no message is in its record of changes.
#[test]
fn an_account_older_than_jmap_is_indexed_for_it() {
    let td = old_account();
    let conn = db(td.path());
    let names = conn
        .prepare(
            "SELECT type || ' ' || name FROM sqlite_master
             WHERE name LIKE 'jmap_%' AND type IN ('trigger', 'table') ORDER BY type DESC",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(names.len() > 5, "{names:?}");
    for name in names {
        conn.execute_batch(&format!("DROP {name}")).unwrap();
    }
    let indexed = || -> i64 {
        crate::jmap::store::sync_account(td.path(), D, L).unwrap();
        conn.query_row("SELECT COUNT(*) FROM jmap_emails", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(indexed(), 3);
    append_message(td.path(), D, L, "INBOX", b"another", vec![]).unwrap();
    assert_eq!(indexed(), 4);
}

#[test]
fn a_missing_standard_folder_is_created_again() {
    let td = seeded();
    imap_state::delete_folder(td.path(), D, L, "Archive").unwrap();
    append_message(td.path(), D, L, "Archive", b"x", vec![]).unwrap();
    fs::remove_dir_all(dir(td.path(), "Trash")).unwrap();
    assert!(imap_state::folder_exists(td.path(), D, L, "Trash").unwrap());
    move_message_by_uid(td.path(), D, L, "INBOX", 1, "Trash").unwrap();
    load_all(td.path());
    assert_consistent(td.path());
}

// ---------------------------------------------------------------------------
// The storage total

#[test]
fn the_storage_total_follows_every_change() {
    for (name, _, operation) in OPERATIONS {
        let td = seeded();
        operation(td.path());
        assert_consistent(td.path());
        // A folder takes its messages with it.
        create_folder_with_special_use(td.path(), D, L, "Work", None).unwrap();
        append_message(td.path(), D, L, "Work", b"work", vec![]).unwrap();
        imap_state::delete_folder(td.path(), D, L, "Work").unwrap();
        assert_consistent(td.path());
        assert!(
            imap_state::storage_quota(td.path(), D, L).unwrap().0 > 0,
            "{name}"
        );
    }
}

#[test]
fn a_wrong_storage_total_never_refuses_mail_and_is_repaired() {
    let td = seeded();
    let set = |bytes: i64| {
        db(td.path())
            .execute("UPDATE account_settings SET used_bytes = ?1", [bytes])
            .unwrap();
    };
    imap_state::set_storage_quota(td.path(), D, L, Some(100)).unwrap();
    // Too high: the exact count decides.
    set(1_000_000);
    append_message(td.path(), D, L, "INBOX", b"fits", vec![]).unwrap();
    assert_consistent(td.path());
    set(-5);
    append_message(td.path(), D, L, "INBOX", b"fits too", vec![]).unwrap();
    assert_consistent(td.path());
    // Too low: found by the next scan.
    set(1);
    drop_file(td.path(), "INBOX", "foreign");
    load_all(td.path());
    assert_consistent(td.path());
    assert!(append_message(td.path(), D, L, "INBOX", &[b'x'; 90], vec![]).is_err());
}

/// Another session's delivery between adding up the messages and correcting
/// the total must not be left out of it.
#[test]
fn a_delivery_during_the_quota_check_is_counted() {
    let td = seeded();
    imap_state::set_storage_quota(td.path(), D, L, Some(100)).unwrap();
    let root = td.path().to_path_buf();
    let mut delivered = false;
    hooks::set(move |at| {
        if at == "usage:added_up" && !std::mem::replace(&mut delivered, true) {
            deliver_message(&root, D, L, b"meanwhile").unwrap();
        }
    });
    assert!(append_message(td.path(), D, L, "INBOX", &[b'x'; 90], vec![]).is_err());
    hooks::clear();
    assert_eq!(bodies(td.path(), "INBOX").len(), 4);
    assert_consistent(td.path());
}

/// Renaming a folder while sessions look at it keeps its messages: at no
/// moment does the index see a folder without its directory.
#[test]
fn a_rename_under_load_keeps_every_message() {
    let td = account();
    let root = td.path();
    create_folder_with_special_use(root, D, L, "Work 0", None).unwrap();
    for index in 0..3 {
        append_message(root, D, L, "Work 0", format!("{index}").as_bytes(), vec![]).unwrap();
    }
    let (before, _) = load_folder(root, D, L, "Work 0").unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    for folder in imap_state::list_folders(root, D, L).unwrap() {
                        // Fails when the folder was renamed meanwhile.
                        let _ = imap_state::folder_summary(root, D, L, &folder.name);
                    }
                }
            });
        }
        for index in 0..20 {
            let (from, to) = (format!("Work {index}"), format!("Work {}", index + 1));
            imap_state::rename_folder(root, D, L, &from, &to).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    let (after, messages) = load_folder(root, D, L, "Work 20").unwrap();
    assert_eq!(after.uidvalidity, before.uidvalidity);
    assert_eq!(
        messages
            .iter()
            .map(|message| message.uid)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(after.highest_modseq, before.highest_modseq);
}

/// The account's connections are few: a message being written to a slow disk
/// must not hold one, nor one that was removed meanwhile come back.
#[test]
fn a_message_is_synced_without_a_connection() {
    let td = account();
    let at_sync = Rc::new(Cell::new(None));
    let (seen, path) = (at_sync.clone(), state_db_path(td.path(), D, L));
    hooks::set(move |at| {
        if at == "append:synced" {
            seen.set(Some(crate::sqlite_pool::in_use(&path)));
        }
    });
    deliver_message(td.path(), D, L, b"Subject: x\r\n\r\nx").unwrap();
    assert_eq!(at_sync.get(), Some(0));

    let root = td.path().to_path_buf();
    hooks::set(move |at| {
        if at == "append:synced" {
            fs::rename(root.join(D).join(L), root.join("removed")).unwrap();
        }
    });
    deliver_message(td.path(), D, L, b"Subject: x\r\n\r\nx").unwrap_err();
    hooks::clear();
    assert!(!td.path().join(D).join(L).exists());
}

/// Copies for several folders are all there, or none is and no file is left.
#[test]
fn copies_are_delivered_together() {
    let td = account();
    let deliver = || {
        let copies = ["INBOX", "Other"].map(|folder| (folder.to_string(), Vec::new()));
        let data = b"Subject: x\r\n\r\nx";
        imap_state::deliver_copies(td.path(), D, L, copies.to_vec(), data)
    };
    let files = |dir: PathBuf| fs::read_dir(dir).unwrap().count();
    let inbox = || files(dir(td.path(), "INBOX").join("new"));
    imap_state::create_folder(td.path(), D, L, "Other").unwrap();
    assert_eq!(deliver().unwrap().len(), 2);
    assert_eq!(
        (inbox(), files(dir(td.path(), "Other").join("new"))),
        (1, 1)
    );

    // The second folder goes away after the first check.
    let root = td.path().to_path_buf();
    hooks::set(move |at| {
        if at == "append:synced" {
            imap_state::delete_folder(&root, D, L, "Other").unwrap();
        }
    });
    deliver().unwrap_err();
    hooks::clear();
    assert_eq!(inbox(), 1);
    assert_eq!(load_folder(td.path(), D, L, "INBOX").unwrap().1.len(), 1);
    let staging = append_staging_path(td.path(), D, L).unwrap();
    assert_eq!(files(staging.parent().unwrap().to_path_buf()), 0);
    assert_consistent(td.path());
}
