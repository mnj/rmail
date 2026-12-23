//! The answers of `folder_view` compared with what they replaced: loading everything and counting, sorting and filtering in memory.

use super::*;
use crate::imap_state::{self, flags_from_text, load_folder, state_db_path};
use crate::sqlite_pool::work;
use std::collections::BTreeSet;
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

/// Small numbers from a fixed sequence (a linear congruential generator).
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % sides
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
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

struct Mailbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
    dice: Dice,
    made: usize,
}

const FOLDERS: &[&str] = &["INBOX", "Archive", "Work", "Work/Old", "Trash"];

impl Mailbox {
    fn new(seed: u64) -> Self {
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

    fn change(&mut self) {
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
    }
}

#[test]
fn answers_equal_those_from_loading_everything() {
    let rounds = std::env::var("RMAIL_TEST_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(6);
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
        measure("message", &|| {
            let (_, message) = message_by_uid(root, D, local, "INBOX", 9).unwrap();
            assert!(message.is_some());
        });
        found
    };
    let (small, large) = (messages("small", 100), messages("large", 1000));
    for ((name, small), (_, large)) in small.into_iter().zip(large) {
        assert!(large <= small + 20, "{name}: {small} steps, then {large}");
    }
}
