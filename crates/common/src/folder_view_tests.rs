//! The answers of `folder_view` and `jmap::store` compared with what they
//! replaced: loading everything and counting, sorting and filtering in memory.

use super::*;
use crate::conversations::{self, tests::sort_all};
use crate::imap_state::{self, flags_from_text, load_folder, state_db_path};
use crate::jmap::store::{self, Candidate, Copy, EmailRow, MailboxRow, ReceivedOrder, Scan};
use crate::maildir::message_path;
use crate::sqlite_pool::work;
use crate::state_indexes::tests::{Missing, STEPS, make_steps, missing_are};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

const D: &str = "example.test";
const L: &str = "user";

fn is(message: &Message, wanted: &str) -> bool {
    message
        .flags
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case(wanted))
}

/// The totals of every folder row are those of its messages.
pub(crate) fn assert_totals(conn: &Connection) {
    let flags = |id: i64| {
        conn.prepare("SELECT flags, size FROM messages WHERE folder_id = ?1")
            .unwrap()
            .query_map([id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .map(|row| {
                let (flags, size) = row.unwrap();
                (flags_from_text(&flags).unwrap(), size)
            })
            .collect::<Vec<_>>()
    };
    let has =
        |flags: &[String], wanted: &str| flags.iter().any(|flag| flag.eq_ignore_ascii_case(wanted));
    let mut statement = conn
        .prepare(
            "SELECT id, name, message_count, unseen_count, deleted_count, deleted_size, total_size
             FROM folders",
        )
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let messages = flags(row.get(0).unwrap());
        let deleted = messages
            .iter()
            .filter(|(flags, _)| has(flags, "\\Deleted"))
            .map(|(_, size)| *size)
            .collect::<Vec<_>>();
        let unseen = messages.iter().filter(|(flags, _)| !has(flags, "\\Seen"));
        assert_eq!(
            [2, 3, 4, 5, 6].map(|column| row.get::<_, i64>(column).unwrap()),
            [
                messages.len() as i64,
                unseen.count() as i64,
                deleted.len() as i64,
                deleted.iter().sum(),
                messages.iter().map(|(_, size)| size).sum(),
            ],
            "totals of {}",
            row.get::<_, String>(1).unwrap()
        );
    }
}

/// Counting a folder by loading it.
fn counted(folder: &str, root: &Path) -> FolderSummary {
    let (folder, messages) = load_folder(root, D, L, folder).unwrap();
    let deleted = messages.iter().filter(|message| is(message, "\\Deleted"));
    FolderSummary {
        folder,
        messages: messages.len(),
        unseen: messages.iter().filter(|m| !is(m, "\\Seen")).count(),
        deleted: deleted.clone().count(),
        deleted_size: deleted.map(|message| message.size).sum(),
        size: messages.iter().map(|message| message.size).sum(),
    }
}

/// Every email with all its copies, read in one go.
fn every_email(conn: &Connection, root: &Path) -> Vec<EmailRow> {
    let mut statement = conn
        .prepare(
            "SELECT e.email_id, e.thread_id, e.received_at, e.sent_at, e.size, e.subject,
                    e.from_text, e.to_text, e.cc_text, e.bcc_text, e.preview, e.has_attachment,
                    f.mailbox_id, f.name, m.uid, m.flags, m.subdir, m.filename
             FROM jmap_emails e
             JOIN messages m ON m.email_id = e.email_id
             JOIN folders f ON f.id = m.folder_id
             ORDER BY e.email_id, f.name, m.uid",
        )
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    let mut out: Vec<EmailRow> = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        let text = |column: usize| row.get::<_, String>(column).unwrap();
        let folder = text(13);
        let dir = mailbox_dir(root, D, L, &folder).unwrap();
        let copy = Copy {
            mailbox_id: text(12),
            uid: row.get::<_, i64>(14).unwrap() as u64,
            flags: flags_from_text(&text(15)).unwrap(),
            path: message_path(&dir, &text(16), &text(17)).unwrap(),
            folder,
        };
        match out.last_mut() {
            Some(last) if last.email_id == text(0) => last.copies.push(copy),
            _ => out.push(EmailRow {
                email_id: text(0),
                thread_id: text(1),
                received_at: row.get(2).unwrap(),
                sent_at: row.get(3).unwrap(),
                size: row.get::<_, i64>(4).unwrap() as u64,
                subject: text(5),
                from: text(6),
                to: text(7),
                cc: text(8),
                bcc: text(9),
                preview: text(10),
                has_attachment: row.get(11).unwrap(),
                copies: vec![copy],
            }),
        }
    }
    out
}

/// Counting emails and threads with sets of their ids.
fn counted_mailboxes(conn: &Connection) -> Vec<MailboxRow> {
    let mut members: HashMap<i64, Vec<(String, String, bool)>> = HashMap::new();
    let mut statement = conn
        .prepare(
            "SELECT m.folder_id, m.email_id, COALESCE(e.thread_id, m.email_id), m.flags
             FROM messages m LEFT JOIN jmap_emails e ON e.email_id = m.email_id",
        )
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let flags = flags_from_text(&row.get::<_, String>(3).unwrap()).unwrap();
        let seen = flags.iter().any(|flag| flag.eq_ignore_ascii_case("\\Seen"));
        members.entry(row.get(0).unwrap()).or_default().push((
            row.get(1).unwrap(),
            row.get(2).unwrap(),
            seen,
        ));
    }
    let distinct = |rows: &[(String, String, bool)], thread: bool, unread: bool| {
        rows.iter()
            .filter(|(_, _, seen)| !(unread && *seen))
            .map(|(email, of, _)| if thread { of } else { email })
            .collect::<HashSet<_>>()
            .len() as u64
    };
    conn.prepare(
        "SELECT id, name, special_use, mailbox_id, name IN (SELECT name FROM subscriptions)
         FROM folders ORDER BY name",
    )
    .unwrap()
    .query_map([], |row| {
        let rows = members.remove(&row.get(0)?).unwrap_or_default();
        Ok(MailboxRow {
            name: row.get(1)?,
            special_use: row.get(2)?,
            mailbox_id: row.get(3)?,
            subscribed: row.get(4)?,
            total_emails: distinct(&rows, false, false),
            unread_emails: distinct(&rows, false, true),
            total_threads: distinct(&rows, true, false),
            unread_threads: distinct(&rows, true, true),
        })
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

/// Small numbers from a fixed sequence (a linear congruential generator).
pub(crate) struct Dice(pub(crate) u64);

impl Dice {
    pub(crate) fn roll(&mut self, sides: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % sides
    }

    pub(crate) fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.roll(from.len())]
    }
}

const FLAGS: &[&str] = &[
    "\\Seen",
    "\\seen",
    "\\SEEN",
    "\\Deleted",
    "\\deleted",
    "\\Flagged",
    "Seen",
    "$Seen",
    "x\"\\\\seen\"",
    "\\Seenish",
    "Ünseen",
];

fn some_flags(dice: &mut Dice) -> Vec<String> {
    let mut flags = BTreeSet::new();
    for _ in 0..dice.roll(4) {
        flags.insert(dice.pick(FLAGS).to_string());
    }
    flags.into_iter().collect()
}

pub(crate) struct Mailbox {
    _dir: tempfile::TempDir,
    pub(crate) root: PathBuf,
    pub(crate) dice: Dice,
    made: usize,
}

pub(crate) const FOLDERS: &[&str] = &["INBOX", "Archive", "Work", "Work/Old", "Trash"];

impl Mailbox {
    pub(crate) fn new(seed: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        imap_state::init_account(&root, D, L).unwrap();
        for folder in ["Work", "Work/Old"] {
            imap_state::create_folder(&root, D, L, folder).unwrap();
        }
        Self {
            _dir: dir,
            root,
            dice: Dice(seed),
            made: 0,
        }
    }

    fn append(&mut self, folder: &str) {
        self.made += 1;
        let number = self.made;
        let earlier = self.dice.roll(number);
        let refs = match self.dice.roll(3) {
            0 => String::new(),
            _ => format!("In-Reply-To: <{earlier}@x>\r\n"),
        };
        let data = format!(
            "From: P{number} <p@x.test>\r\nSubject: S{}\r\nMessage-ID: <{number}@x>\r\n{refs}\r\n{}",
            number % 7,
            "x".repeat(self.dice.roll(50))
        );
        // Many messages with the same date.
        let date = 1_700_000_000 + self.dice.roll(5) as i64;
        let flags = some_flags(&mut self.dice);
        imap_state::append_message_with_internal_date(
            &self.root,
            D,
            L,
            folder,
            data.as_bytes(),
            flags,
            Some((date, 0)),
        )
        .unwrap();
    }

    /// Up to five messages of a folder that has some.
    fn some_uids(&mut self, folder: &str) -> Vec<u64> {
        let (_, messages) = load_folder(&self.root, D, L, folder).unwrap();
        if messages.is_empty() {
            return Vec::new();
        }
        let uids = (0..=self.dice.roll(5))
            .map(|_| self.dice.pick(&messages).uid)
            .collect::<BTreeSet<_>>();
        uids.into_iter().collect()
    }

    pub(crate) fn change(&mut self) {
        let folder = *self.dice.pick(FOLDERS);
        let other = *self.dice.pick(FOLDERS);
        let root = self.root.clone();
        match self.dice.roll(12) {
            0..=4 => self.append(folder),
            5 | 6 => {
                for uid in self.some_uids(folder) {
                    let flags = some_flags(&mut self.dice);
                    imap_state::set_uid_flags(&root, D, L, folder, uid, flags).unwrap();
                }
            }
            7 | 8 => {
                // Copies within a folder too: one email, twice in a mailbox.
                let uids = self.some_uids(folder);
                let moves = self.dice.roll(2) == 0 && folder != other;
                imap_state::transfer_messages_by_uid(&root, D, L, folder, &uids, other, moves)
                    .unwrap();
            }
            9 => {
                let uids = self.some_uids(folder);
                imap_state::delete_messages_by_uid(&root, D, L, folder, &uids).unwrap();
            }
            10 => {
                // Another program adds, changes or deletes a file.
                let dir = mailbox_dir(&root, D, L, folder).unwrap();
                match self.some_uids(folder).pop() {
                    Some(uid) if self.dice.roll(2) == 0 => {
                        let (_, found) = message_by_uid(&root, D, L, folder, uid).unwrap();
                        std::fs::remove_file(found.unwrap().path).unwrap();
                    }
                    _ => {
                        self.made += 1;
                        let name = format!("{}.outside", self.made);
                        std::fs::write(dir.join("new").join(name), "Subject: S1\r\n\r\n").unwrap();
                    }
                }
            }
            _ => {
                if folder.starts_with("Work/") {
                    imap_state::delete_folder(&root, D, L, folder).unwrap();
                    imap_state::create_folder(&root, D, L, folder).unwrap();
                }
            }
        }
    }

    fn check(&mut self) {
        let root = self.root.clone();
        // Folder lists, counts, pages and single messages.
        let summaries = imap_state::list_folder_summaries(&root, D, L).unwrap();
        let names = imap_state::list_folders(&root, D, L).unwrap();
        assert_eq!(summaries.len(), names.len());
        for (summary, folder) in summaries.iter().zip(names) {
            assert_eq!(*summary, counted(&folder.name, &root));
            let one = imap_state::folder_summary(&root, D, L, &folder.name).unwrap();
            assert_eq!(one.as_ref(), Some(summary));
            let (_, mut all) = load_folder(&root, D, L, &folder.name).unwrap();
            all.sort_by(|a, b| (b.internaldate.cmp(&a.internaldate)).then(b.uid.cmp(&a.uid)));
            for _ in 0..3 {
                let (offset, limit) = (self.dice.roll(all.len() + 3), self.dice.roll(9));
                let page = all.iter().skip(offset).take(limit).cloned().collect();
                let expected = MessagePage {
                    total: all.len(),
                    messages: page,
                };
                let found = newest_messages(&root, D, L, &folder.name, offset, limit).unwrap();
                assert_eq!(found, (summary.folder.clone(), expected));
            }
            let mut uids = all.iter().map(|message| message.uid).collect::<Vec<_>>();
            uids.extend([0, u64::from(u32::MAX), u64::MAX]);
            let (_, found) = messages_by_uid(&root, D, L, &folder.name, &uids).unwrap();
            assert_eq!(found, all);
        }

        // What JMAP reads, with any of the indexes missing (see `state_indexes`).
        let conn = store::open(&root, D, L).unwrap();
        make_steps(&conn, self.dice.roll(STEPS + 1));
        assert_eq!(store::mailboxes(&conn).unwrap(), counted_mailboxes(&conn));
        store::sync_account(&root, D, L).unwrap();
        assert_totals(&conn);
        let mailboxes = store::mailboxes(&conn).unwrap();
        assert_eq!(mailboxes, counted_mailboxes(&conn));
        let every = every_email(&conn, &root);
        let mut wanted = every
            .iter()
            .map(|row| row.email_id.clone())
            .collect::<Vec<_>>();
        wanted.retain(|_| self.dice.roll(3) > 0);
        wanted.reverse();
        wanted.extend(["nothing".to_string(), "'".to_string()]);
        wanted.extend(wanted.first().cloned());
        let mut found = store::emails(&conn, &root, D, L, &wanted).unwrap();
        for row in &mut found {
            row.copies
                .sort_by(|a, b| (&a.folder, a.uid).cmp(&(&b.folder, b.uid)));
        }
        let expected = every.iter().filter(|row| wanted.contains(&row.email_id));
        assert!(found.iter().eq(expected));

        // Scans, by a user who may read everything or only some mailboxes.
        for shared in [false, true] {
            let readable = mailboxes
                .iter()
                .map(|row| row.mailbox_id.clone())
                .filter(|_| !shared || self.dice.roll(2) == 0)
                .collect::<HashSet<_>>();
            let mut wanted = vec![None, Some("nowhere")];
            wanted.extend(mailboxes.iter().map(|row| Some(row.mailbox_id.as_str())));
            for mailbox in wanted {
                for unseen in [false, mailbox.is_some()] {
                    self.check_scan(&conn, &every, &readable, mailbox, unseen);
                }
            }
        }
    }

    fn check_scan(
        &mut self,
        conn: &Connection,
        every: &[EmailRow],
        readable: &HashSet<String>,
        mailbox: Option<&str>,
        unseen: bool,
    ) {
        let order = *self
            .dice
            .pick(&[ReceivedOrder::NewestFirst, ReceivedOrder::OldestFirst]);
        let scan = Scan {
            mailbox,
            unseen,
            reads: &|id| readable.contains(id),
            order,
            fields: true,
            copies: true,
        };
        let mut found = Vec::new();
        store::scan(conn, &scan, |mut email| {
            email.copies.sort();
            found.push(email);
            Ok(true)
        })
        .unwrap();
        let mut expected = every
            .iter()
            .map(|row| {
                let mut copies = row
                    .copies
                    .iter()
                    .filter(|copy| readable.contains(&copy.mailbox_id))
                    .map(|copy| (copy.mailbox_id.clone(), copy.flags.clone()))
                    .collect::<Vec<_>>();
                copies.sort();
                Candidate {
                    email_id: row.email_id.clone(),
                    thread_id: row.thread_id.clone(),
                    received_at: row.received_at,
                    sent_at: row.sent_at,
                    size: row.size,
                    has_attachment: row.has_attachment,
                    subject: row.subject.clone(),
                    from: row.from.clone(),
                    to: row.to.clone(),
                    cc: row.cc.clone(),
                    bcc: row.bcc.clone(),
                    copies,
                }
            })
            .filter(|email| match mailbox {
                None => !email.copies.is_empty(),
                Some(wanted) => email.copies.iter().any(|(id, _)| id == wanted),
            })
            .collect::<Vec<_>>();
        expected.sort_by(|a, b| {
            let received = a.received_at.cmp(&b.received_at);
            match order {
                ReceivedOrder::NewestFirst => received.reverse(),
                ReceivedOrder::OldestFirst => received,
            }
            .then_with(|| a.email_id.cmp(&b.email_id))
        });
        if unseen {
            // It may show more than the unread ones, but never fewer.
            found.retain(|email| !email.has_flag("\\Seen"));
            expected.retain(|email| !email.has_flag("\\Seen"));
        } else if let Some(mailbox) = mailbox.filter(|id| readable.contains(*id)) {
            let count = store::count_in_mailbox(conn, mailbox).unwrap();
            assert_eq!(count, expected.len());
        }
        assert_eq!(found, expected);
    }
}

#[test]
fn answers_equal_those_from_loading_everything() {
    let rounds = std::env::var("RMAIL_TEST_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(6);
    let _left = missing_are(Missing::Left);
    for seed in 0..rounds {
        let mut mailbox = Mailbox::new(seed);
        for _ in 0..6 {
            for _ in 0..12 {
                mailbox.change();
            }
            mailbox.check();
        }
    }
}

/// Emails that arrived since the last indexing are counted by no scan.
#[test]
fn an_email_that_is_not_indexed_yet_is_not_counted() {
    let mut mailbox = Mailbox::new(1);
    let count = |mailbox: &Mailbox| {
        let conn = store::open(&mailbox.root, D, L).unwrap();
        let inbox = imap_state::find_folder(&mailbox.root, D, L, "INBOX").unwrap();
        store::count_in_mailbox(&conn, &inbox.unwrap().mailbox_id).unwrap()
    };
    mailbox.append("INBOX");
    assert_eq!(count(&mailbox), 0);
    store::sync_account(&mailbox.root, D, L).unwrap();
    assert_eq!(count(&mailbox), 1);
    mailbox.append("INBOX");
    assert_eq!(count(&mailbox), 1);
    store::sync_account(&mailbox.root, D, L).unwrap();
    assert_eq!(count(&mailbox), 2);
}

/// A folder that is small in its account is read on its own (`SMALL_FOLDER`).
#[test]
fn an_email_that_is_twice_in_a_small_folder_is_shown_once() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    imap_state::init_account(root, D, L).unwrap();
    for _ in 0..60 {
        imap_state::append_message(root, D, L, "INBOX", b"Subject: x\r\n\r\n", vec![]).unwrap();
    }
    imap_state::create_folder(root, D, L, "Few").unwrap();
    for uids in [vec![5, 7], vec![5]] {
        imap_state::transfer_messages_by_uid(root, D, L, "INBOX", &uids, "Few", false).unwrap();
    }
    store::sync_account(root, D, L).unwrap();
    let conn = store::open(root, D, L).unwrap();
    let few = store::mailboxes(&conn).unwrap();
    let few = few.iter().find(|row| row.name == "Few").unwrap();
    let mut shown = Vec::new();
    let scan = Scan {
        mailbox: Some(&few.mailbox_id),
        unseen: true,
        reads: &|_| true,
        order: ReceivedOrder::NewestFirst,
        fields: false,
        copies: true,
    };
    store::scan(&conn, &scan, |email| {
        shown.push(email.copies.len());
        Ok(true)
    })
    .unwrap();
    shown.sort();
    assert_eq!(shown, [2, 3]);
}

/// A mailbox ten times as large makes these no more expensive.
#[test]
fn the_work_does_not_grow_with_the_folder() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let messages = |local: &str, count: usize| {
        imap_state::init_account(root, D, local).unwrap();
        for index in 0..count {
            imap_state::append_message_with_internal_date(
                root,
                D,
                local,
                "INBOX",
                format!("Message-ID: <{index}@x>\r\n\r\n").as_bytes(),
                vec![],
                Some((1_700_000_000 + (index / 3) as i64, 0)),
            )
            .unwrap();
        }
        store::sync_account(root, D, local).unwrap();
        store::sync_account(root, D, local).unwrap();
        let conn = store::open(root, D, local).unwrap();
        let mut found: Vec<(&str, u64)> = Vec::new();
        let mut measure = |name, run: &dyn Fn()| {
            let database = state_db_path(root, D, local);
            found.push((name, work::least(&database, run)));
        };
        measure("summaries", &|| {
            imap_state::list_folder_summaries(root, D, local).unwrap();
        });
        measure("page", &|| {
            let (_, page) = newest_messages(root, D, local, "INBOX", 10, 20).unwrap();
            assert_eq!((page.total, page.messages.len()), (count, 20));
        });
        sort_all(root, D, local);
        measure("conversation", &|| {
            let (_, found) =
                conversations::conversation((root, D, local), "INBOX", false, 9).unwrap();
            assert_eq!(found.unwrap().len(), 1);
        });
        measure("nothing to sort", &|| {
            assert!(conversations::sort_new(root, D, local, "INBOX").unwrap());
        });
        measure("message", &|| {
            let (_, message) = message_by_uid(root, D, local, "INBOX", 9).unwrap();
            assert!(message.is_some());
        });
        let id = &message_by_uid(root, D, local, "INBOX", 9)
            .unwrap()
            .1
            .unwrap()
            .email_id;
        measure("emails", &|| {
            let found = store::emails(&conn, root, D, local, std::slice::from_ref(id));
            assert_eq!(found.unwrap().len(), 1);
        });
        measure("prune", &|| store::prune(&conn).unwrap());
        let inbox = imap_state::find_folder(root, D, local, "INBOX")
            .unwrap()
            .unwrap();
        for order in [ReceivedOrder::NewestFirst, ReceivedOrder::OldestFirst] {
            measure("scan", &|| {
                let scan = Scan {
                    mailbox: Some(&inbox.mailbox_id),
                    unseen: false,
                    reads: &|_| true,
                    order,
                    fields: true,
                    copies: true,
                };
                let mut shown = 0;
                store::scan(&conn, &scan, |_| {
                    shown += 1;
                    Ok(shown < 20)
                })
                .unwrap();
                assert_eq!(shown, 20);
            });
        }
        found
    };
    let (small, large) = (messages("small", 100), messages("large", 1000));
    for ((name, small), (_, large)) in small.into_iter().zip(large) {
        assert!(large <= small + 20, "{name}: {small} steps, then {large}");
    }
}

/// While an upgraded account gets its indexes, one by one, a query may read all
/// of the account, but not again and again: with ten times the messages it
/// takes ten times the work at most.
#[test]
fn the_work_never_grows_faster_than_the_account() {
    let _left = missing_are(Missing::Left);
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    // Two folders that share the account, and a small one.
    let folder_of = |index: usize| match index % 50 {
        0 => "Few",
        other if other % 2 == 0 => "INBOX",
        _ => "Archive",
    };
    let work = |local: &str, count: usize| {
        imap_state::init_account(root, D, local).unwrap();
        imap_state::create_folder(root, D, local, "Few").unwrap();
        let append = |index: usize| {
            imap_state::append_message_with_internal_date(
                root,
                D,
                local,
                folder_of(index),
                format!(
                    "Message-ID: <{index}@x>\r\nIn-Reply-To: <{}@x>\r\n\r\n",
                    index / 5
                )
                .as_bytes(),
                match index % 3 {
                    0 => vec![],
                    _ => vec!["\\Seen".to_string()],
                },
                Some((1_700_000_000 + (index / 3) as i64, 0)),
            )
            .unwrap()
        };
        for index in 0..count {
            append(index);
        }
        store::sync_account(root, D, local).unwrap();
        store::sync_account(root, D, local).unwrap();
        sort_all(root, D, local);
        let conn = store::open(root, D, local).unwrap();
        let database = state_db_path(root, D, local);
        let mailbox = |name: &str| {
            let found = imap_state::find_folder(root, D, local, name).unwrap();
            found.unwrap().mailbox_id
        };
        let mailboxes = [mailbox("INBOX"), mailbox("Few")];
        let uids = newest_uids(root, D, local, "INBOX").unwrap().1;
        let (_, some) = messages_by_uid(root, D, local, "INBOX", &uids[..5]).unwrap();
        let ids = some.into_iter().map(|m| m.email_id).collect::<Vec<_>>();
        let thread = store::emails(&conn, root, D, local, &ids[..1]).unwrap();
        let thread = [thread[0].thread_id.clone()];
        let mut found: Vec<(String, u64)> = Vec::new();
        for steps in 0..=STEPS {
            make_steps(&conn, steps);
            let mut measure = |name: &str, run: &mut dyn FnMut()| {
                let taken = work::least(&database, run);
                found.push((format!("{name} after {steps} steps"), taken));
            };
            measure("summaries", &mut || {
                imap_state::list_folder_summaries(root, D, local).unwrap();
            });
            measure("page", &mut || {
                newest_messages(root, D, local, "INBOX", 10, 20).unwrap();
            });
            measure("conversations", &mut || {
                let at = (root, D, local);
                conversations::newest_conversations(at, "INBOX", false, 10, 20).unwrap();
            });
            measure("conversation", &mut || {
                conversations::conversation((root, D, local), "INBOX", false, uids[0]).unwrap();
            });
            measure("uids", &mut || {
                newest_uids(root, D, local, "INBOX").unwrap();
            });
            measure("message", &mut || {
                message_by_uid(root, D, local, "INBOX", uids[0]).unwrap();
            });
            measure("mailboxes", &mut || {
                store::mailboxes(&conn).unwrap();
            });
            measure("emails", &mut || {
                let found = store::emails(&conn, root, D, local, &ids).unwrap();
                assert_eq!(found.len(), ids.len());
            });
            measure("threads", &mut || {
                assert_eq!(store::threads(&conn, &thread).unwrap().len(), 1);
            });
            measure("changes", &mut || {
                store::changes(&conn, "Email", 0, None).unwrap().unwrap();
            });
            measure("prune", &mut || store::prune(&conn).unwrap());
            for (at, id) in mailboxes.iter().enumerate() {
                measure(&format!("count of mailbox {at}"), &mut || {
                    store::count_in_mailbox(&conn, id).unwrap();
                });
            }
            for (mailbox, unseen) in [
                (None, false),
                (Some(&mailboxes[0]), false),
                (Some(&mailboxes[0]), true),
                (Some(&mailboxes[1]), false),
                (Some(&mailboxes[1]), true),
            ] {
                for order in [ReceivedOrder::NewestFirst, ReceivedOrder::OldestFirst] {
                    let scan = Scan {
                        mailbox: mailbox.map(String::as_str),
                        unseen,
                        reads: &|_| true,
                        order,
                        fields: true,
                        copies: true,
                    };
                    let name = format!("scan of {:?} {unseen} {order:?}", scan.mailbox.is_some());
                    measure(&name, &mut || {
                        store::scan(&conn, &scan, |_| Ok(true)).unwrap();
                    });
                }
            }
            // Changes, with the triggers they set off.
            let mut next = count + steps * 100;
            measure("append and index", &mut || {
                next += 1;
                append(next);
                store::sync_account(root, D, local).unwrap();
            });
            measure("append and sort", &mut || {
                next += 1;
                append(next);
                assert!(conversations::sort_new(root, D, local, "INBOX").unwrap());
            });
            let last = || newest_uids(root, D, local, "INBOX").unwrap().1[0];
            let mut flags = vec!["\\Seen".to_string()];
            measure("set flags", &mut || {
                flags.push(format!("k{}", flags.len()));
                imap_state::set_uid_flags(root, D, local, "INBOX", last(), flags.clone()).unwrap();
            });
            measure("copy", &mut || {
                imap_state::transfer_messages_by_uid(
                    root,
                    D,
                    local,
                    "INBOX",
                    &[last()],
                    "Few",
                    false,
                )
                .unwrap();
            });
            measure("move and delete", &mut || {
                let uid = last();
                imap_state::transfer_messages_by_uid(
                    root,
                    D,
                    local,
                    "INBOX",
                    &[uid],
                    "Archive",
                    true,
                )
                .unwrap();
                let uid = newest_uids(root, D, local, "Archive").unwrap().1[0];
                imap_state::delete_messages_by_uid(root, D, local, "Archive", &[uid]).unwrap();
            });
        }
        found
    };
    let (small, large) = (work("small", 200), work("large", 2000));
    let show = std::env::var_os("RMAIL_TEST_SHOW_WORK").is_some();
    let mut too_much = Vec::new();
    for ((name, small), (_, large)) in small.into_iter().zip(large) {
        if show {
            eprintln!("{name}: {small}, {large}");
        }
        if large > small * 14 + 500 {
            too_much.push(format!("{name}: {small} steps, then {large}"));
        }
    }
    assert!(too_much.is_empty(), "{}", too_much.join("\n"));
}

/// Only opening a folder in an IMAP session makes it.
#[test]
fn a_view_of_a_folder_that_is_gone_does_not_make_it() {
    let td = tempfile::tempdir().unwrap();
    imap_state::init_account(td.path(), D, L).unwrap();
    let missing =
        |error: anyhow::Error| assert!(error.is::<imap_state::FolderMissing>(), "{error:#}");
    let gone = |name: &str| {
        let folders = imap_state::list_folders(td.path(), D, L).unwrap();
        assert!(folders.iter().all(|folder| folder.name != name));
        let dir = crate::maildir::mailbox_dir(td.path(), D, L, name).unwrap();
        assert!(!dir.exists());
    };
    missing(folder(td.path(), D, L, "Work").unwrap_err());
    missing(newest_uids(td.path(), D, L, "Work").unwrap_err());
    missing(newest_messages(td.path(), D, L, "Work", 0, 9).unwrap_err());
    missing(message_by_uid(td.path(), D, L, "Work", 1).unwrap_err());
    gone("Work");

    // Also when it goes while it is being read.
    for rename in [true, false] {
        imap_state::create_folder(td.path(), D, L, "Work").unwrap();
        let root = td.path().to_path_buf();
        crate::folder_sync::hooks::set(move |at| {
            if at == "folder:reconciled" {
                match rename {
                    true => imap_state::rename_folder(&root, D, L, "Work", "Renamed").unwrap(),
                    false => imap_state::delete_folder(&root, D, L, "Work").unwrap(),
                }
            }
        });
        let result = messages_by_uid(td.path(), D, L, "Work", &[1]);
        crate::folder_sync::hooks::clear();
        missing(result.unwrap_err());
        gone("Work");
    }
}
