use super::*;
use crate::folder_sync::tests::db;
use crate::folder_view::tests::{Dice, FOLDERS, Mailbox};
use crate::imap_state::{
    append_message_with_internal_date, delete_messages_by_uid, init_account, load_folder,
    transfer_messages_by_uid,
};

const D: &str = "example.test";
const L: &str = "user";

/// Sort all there is, as the background does.
pub(crate) fn sort_all(root: &Path, domain: &str, localpart: &str) {
    while sort_batch(root, domain, localpart).unwrap() > 0 {}
    let conn = imap_state::open_account(root, domain, localpart).unwrap();
    assert!(!any_unsorted(&conn).unwrap());
}

/// In each folder, the newest message of each conversation leads, no other one,
/// and every message without a conversation.
pub(crate) fn assert_leading(conn: &Connection) {
    let wrong: Vec<(i64, bool)> = conn
        .prepare(
            "SELECT id, leads FROM messages m
             WHERE leads != (conversation_id IS NULL OR NOT EXISTS (
                 SELECT 1 FROM messages o
                 WHERE o.conversation_id = m.conversation_id AND o.folder_id = m.folder_id
                   AND (o.internaldate, o.uid) > (m.internaldate, m.uid)))",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(wrong.is_empty(), "{wrong:?}");
    // And none is left behind without a message.
    let empty: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM conversations c
             WHERE NOT EXISTS (SELECT 1 FROM messages WHERE conversation_id = c.id)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(empty, 0);
}

struct Post {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Post {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        init_account(&root, D, L).unwrap();
        Self { _dir: dir, root }
    }

    /// Put a message with the id `date` there, which refers to `refs`.
    fn put(&self, folder: &str, date: i64, subject: &str, refs: &[i64]) -> u64 {
        self.put_from(folder, "Anna <anna@example.test>", date, subject, refs)
    }

    fn put_from(&self, folder: &str, from: &str, date: i64, subject: &str, refs: &[i64]) -> u64 {
        let refs = refs
            .iter()
            .map(|id| format!(" <{id}@x>"))
            .collect::<String>();
        let data = format!(
            "From: {from}\r\nSubject: {subject}\r\nMessage-ID: <{date}@x>\r\nReferences:{refs}\r\n\r\n{date}"
        );
        let at = Some((date, 0));
        append_message_with_internal_date(&self.root, D, L, folder, data.as_bytes(), vec![], at)
            .unwrap();
        let (_, all) = load_folder(&self.root, D, L, folder).unwrap();
        all.last().unwrap().uid
    }

    fn at(&self) -> (&Path, &str, &str) {
        (&self.root, D, L)
    }

    fn sort(&self) {
        assert!(sort_new(&self.root, D, L, "INBOX").unwrap());
        assert_leading(&db(&self.root));
    }

    fn page(&self, folder: &str) -> ConversationPage {
        newest_conversations(self.at(), folder, false, 0, 100)
            .unwrap()
            .1
    }

    /// The dates of the messages in each conversation.
    fn groups(&self) -> BTreeSet<Vec<i64>> {
        let conn = db(&self.root);
        let mut groups: HashMap<i64, Vec<i64>> = HashMap::new();
        conn.prepare("SELECT conversation_id, internaldate FROM messages ORDER BY internaldate")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .for_each(|row| {
                let (id, date) = row.unwrap();
                groups.entry(id).or_default().push(date);
            });
        groups.into_values().collect()
    }

    fn move_to(&self, from: &str, uid: u64, to: &str) {
        transfer_messages_by_uid(&self.root, D, L, from, &[uid], to, true).unwrap();
    }
}

#[test]
fn what_refers_to_each_other_about_one_subject_belongs_together() {
    let post = Post::new();
    post.put("INBOX", 1, "Lunch", &[]);
    // The same subject alone means nothing.
    post.put("INBOX", 2, "Re: Lunch", &[]);
    post.put("Sent", 3, "Re: Lunch", &[1]);
    post.put("INBOX", 4, "AW: Re: Lunch", &[1, 3]);
    // Something new, written as an answer.
    post.put("INBOX", 5, "Holiday", &[4]);
    post.put("INBOX", 6, "Re: Holiday", &[5]);
    post.sort();
    let expected: BTreeSet<_> = [vec![1, 3, 4], vec![2], vec![5, 6]].into();
    assert_eq!(post.groups(), expected);

    let page = post.page("INBOX");
    let dates = page.rows.iter().map(|(message, _)| message.internaldate);
    assert_eq!((page.total, dates.collect::<Vec<_>>()), (3, vec![6, 4, 2]));
    let lunch = page.rows[1].1.as_ref().unwrap();
    assert_eq!((lunch.count, &lunch.uids[..]), (3, &[3, 1][..]));
}

/// Two halves of an exchange are two conversations until the message between
/// them arrives.
#[test]
fn a_late_message_joins_two_halves() {
    let post = Post::new();
    post.put("INBOX", 1, "Lunch", &[]);
    post.put("INBOX", 2, "Re: Lunch", &[1]);
    post.put("INBOX", 5, "Re: Lunch", &[4]);
    post.put("INBOX", 6, "Holiday", &[4]);
    post.put("INBOX", 7, "Holiday", &[1]);
    post.sort();
    assert_eq!(post.groups().len(), 4);
    // Older than what is there, and it names an ancestor of each half.
    post.put("INBOX", 4, "Re: Lunch", &[2]);
    post.sort();
    let expected: BTreeSet<_> = [vec![1, 2, 4, 5], vec![6, 7]].into();
    assert_eq!(post.groups(), expected);
    assert_eq!(post.page("INBOX").total, 2);
    // The ids that JMAP and IMAP gave out stay as they were.
    let threads: i64 = db(&post.root)
        .query_row(
            "SELECT COUNT(DISTINCT thread_id) FROM jmap_emails",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(threads, 2);
}

/// Whatever order messages arrive and are sorted in, the groups are the same, as
/// long as none reaches a limit on what is joined.
#[test]
fn the_order_makes_no_difference() {
    for seed in 0..12 {
        let mut dice = Dice(seed);
        let mut mails = (0..18)
            .map(|id: i64| {
                let refs = (0..dice.roll(3)).map(|_| dice.roll(24) as i64).collect();
                (id, dice.roll(3), refs)
            })
            .collect::<Vec<(i64, usize, Vec<i64>)>>();
        // Joined by references, and split by subject.
        let mut half = (0..24).collect::<Vec<i64>>();
        for (id, _, refs) in &mails {
            for reference in refs {
                let (gone, kept) = (half[*id as usize], half[*reference as usize]);
                half.iter_mut()
                    .filter(|one| **one == gone)
                    .for_each(|one| *one = kept);
            }
        }
        let mut expected: HashMap<(i64, usize), Vec<i64>> = HashMap::new();
        for (id, subject, _) in &mails {
            expected
                .entry((half[*id as usize], *subject))
                .or_default()
                .push(*id);
        }
        let expected = expected.into_values().collect::<BTreeSet<_>>();
        for _ in 0..3 {
            let post = Post::new();
            for index in (1..mails.len()).rev() {
                mails.swap(index, dice.roll(index + 1));
            }
            for (id, subject, refs) in &mails {
                post.put("INBOX", *id, &format!("S{subject}"), refs);
                if dice.roll(3) == 0 {
                    post.sort();
                }
            }
            post.sort();
            assert_eq!(post.groups(), expected, "seed {seed}");
        }
    }
}

/// Encrypted messages carry a subject that says nothing.
#[test]
fn a_hidden_subject_belongs_to_the_only_one_there_is() {
    for order in [[1, 2, 3], [3, 2, 1], [2, 1, 3]] {
        let post = Post::new();
        for id in order {
            let subject = if id == 1 { "Lunch" } else { "..." };
            post.put("INBOX", id, subject, if id == 1 { &[] } else { &[1] });
            post.sort();
        }
        assert_eq!(post.groups(), [vec![1, 2, 3]].into(), "{order:?}");
    }
    // Not when there is a choice, and not without a reference.
    let post = Post::new();
    post.put("INBOX", 1, "Lunch", &[]);
    post.put("INBOX", 2, "Holiday", &[1]);
    post.sort();
    post.put("INBOX", 3, "...", &[1]);
    post.put("INBOX", 4, "...", &[]);
    post.sort();
    assert_eq!(post.groups().len(), 4);
}

/// Junk with the references of two conversations does not make them one, and
/// belongs to neither.
#[test]
fn junk_connects_nothing() {
    for folder in ["Junk", "INBOX"] {
        let post = Post::new();
        post.put("INBOX", 1, "Lunch", &[]);
        post.put("INBOX", 2, "Lunch", &[]);
        post.put(folder, 3, "Lunch", &[1, 2]);
        post.sort();
        let groups = if folder == "Junk" { 3 } else { 1 };
        assert_eq!(post.groups().len(), groups, "{folder}");
    }
}

/// Nor does it matter when it comes: before those it names, after them, or
/// newer than all when an account is sorted for the first time.
#[test]
fn junk_connects_nothing_whenever_it_is_sorted() {
    for (junk_first, sorted_between) in [(true, true), (true, false), (false, true), (false, false)]
    {
        let post = Post::new();
        let junk = || post.put("Junk", 9, "Report", &[1, 2, 3]);
        let step = || {
            if sorted_between {
                post.sort();
            }
        };
        let mut uid = 0;
        if junk_first {
            uid = junk();
            step();
        }
        for date in 1..=3 {
            post.put("INBOX", date, "Report", &[]);
            step();
        }
        if !junk_first {
            uid = junk();
        }
        post.sort();
        post.put("INBOX", 4, "Report", &[1]);
        post.sort();
        let apart: BTreeSet<_> = [vec![1, 4], vec![2], vec![3], vec![9]].into();
        assert_eq!(post.groups(), apart, "{junk_first} {sorted_between}");
        // Taken out, it connects what it names, and what comes later too.
        post.move_to("Junk", uid, "INBOX");
        post.sort();
        assert_eq!(post.groups(), [vec![1, 2, 3, 4, 9]].into());
    }
}

/// Encrypted messages keep the topic they get from the others. Junk has no say
/// in that, until somebody takes it out of there.
#[test]
fn junk_names_no_topic() {
    for subject in ["Cheap", "Lunch"] {
        let post = Post::new();
        post.put("INBOX", 1, "...", &[]);
        post.sort();
        let junk = post.put("Junk", 2, subject, &[1]);
        post.sort();
        post.put("INBOX", 3, "Lunch", &[1]);
        post.sort();
        let apart: BTreeSet<_> = [vec![1, 3], vec![2]].into();
        assert_eq!(post.groups(), apart);
        post.move_to("Junk", junk, "INBOX");
        post.sort();
        let expected = match subject {
            "Lunch" => [vec![1, 2, 3]].into(),
            _ => apart,
        };
        assert_eq!(post.groups(), expected);
        // What the user puts in Junk stays where it was sorted.
        post.move_to("INBOX", 2, "Junk");
        post.sort();
        assert_eq!(post.groups(), expected);
    }
}

/// A mail that names everything there is connects a few of them.
#[test]
fn one_message_connects_no_more_than_a_few() {
    let post = Post::new();
    let loose = 3 * MAX_JOINS as i64;
    for date in 1..=loose {
        post.put("INBOX", date, &format!("S{date}"), &[]);
    }
    sort_all(&post.root, D, L);
    post.put("INBOX", 100, "All", &(1..=loose).collect::<Vec<_>>());
    post.sort();
    let roots = "SELECT COUNT(DISTINCT root) FROM conversations";
    let left: i64 = db(&post.root)
        .query_row(roots, [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, loose - MAX_JOINS as i64);
}

#[test]
fn the_larger_group_is_found_and_two_large_ones_stay_two() {
    let post = Post::new();
    let conn = db(&post.root);
    let sizes = [0_i64, 1, 15, 16, 17, 63, 64, 65, 300, 4_095, 4_096, 5_000];
    for (id, size) in (1_i64..).zip(sizes) {
        conn.execute(
            "INSERT INTO conversations(id, root, topic, part) VALUES(?1, ?2, 1, 0)",
            params![id, size.to_string()],
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
             INSERT INTO messages(folder_id, filename, subdir, uid, flags, size, internaldate,
                                  conversation_id)
             SELECT (SELECT id FROM folders WHERE name = 'INBOX'), ?1 || '.' || i, 'cur',
                    ?1 * 10000 + i, '', 1, i, ?1 FROM n WHERE ?2 > 0",
            [id, size],
        )
        .unwrap();
    }
    for a in sizes {
        for b in sizes {
            let larger = at_least_as_large(&conn, &a.to_string(), &b.to_string()).unwrap();
            let too_large = a.min(b) >= TOO_LARGE;
            assert_eq!(
                larger,
                (!too_large).then_some((a >= b, a.min(b))),
                "{a} {b}"
            );
        }
    }
    let joined = |a: &str, b: &str| join(&conn, a.to_string(), b.to_string()).unwrap();
    assert_eq!(joined("4096", "5000"), ("4096".to_string(), 0));
    assert_eq!(joined("17", "5000"), ("5000".to_string(), 17));
    let roots = "SELECT COUNT(DISTINCT root) FROM conversations";
    let left: i64 = conn.query_row(roots, [], |row| row.get(0)).unwrap();
    assert_eq!(left, sizes.len() as i64 - 1);
}

/// Nor does it move more than so many, however few groups they are in.
#[test]
fn one_message_moves_no_more_than_so_many() {
    let post = Post::new();
    let conn = db(&post.root);
    for id in 1_i64..=5 {
        conn.execute(
            "INSERT INTO conversations(id, root, topic, part) VALUES(?1, 'g' || ?1, ?1, 0)",
            [id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO jmap_thread_refs(message_id, thread_id) VALUES('m' || ?1, 'g' || ?1)",
            [id],
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500)
             INSERT INTO messages(folder_id, filename, subdir, uid, flags, size, internaldate,
                                  conversation_id)
             SELECT (SELECT id FROM folders WHERE name = 'INBOX'), ?1 || '.' || i, 'cur',
                    ?1 * 10000 + i, '', 1, i, ?1 FROM n",
            [id],
        )
        .unwrap();
    }
    let summary = Summary {
        refs: (1..=5).map(|id| format!("m{id}")).collect(),
        ..Summary::default()
    };
    connect(&conn, "new", &summary).unwrap();
    let left: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT root) FROM conversations",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(left, 3);
}

/// Large files take long to read: what was read in time is sorted, and at
/// least one always.
#[test]
fn what_takes_too_long_is_sorted_later() {
    let post = Post::new();
    for date in 1..=3 {
        post.put("INBOX", date, "Lunch", &[]);
    }
    let conn = db(&post.root);
    let account = Account {
        root: &post.root,
        domain: D,
        localpart: L,
    };
    let past = Some(Instant::now());
    for left in (0..3).rev() {
        let waiting = unsorted(&conn, None, 9).unwrap();
        assert_eq!(sort(&conn, &account, &waiting, past).unwrap(), 1);
        assert_eq!(unsorted(&conn, None, 9).unwrap().len(), left);
    }
}

fn dates(members: &[Member]) -> Vec<(&str, i64)> {
    members
        .iter()
        .map(|member| (member.folder.as_str(), member.internaldate))
        .collect()
}

#[test]
fn opening_shows_every_folder_but_what_was_thrown_away() {
    let post = Post::new();
    let first = post.put("INBOX", 1, "Lunch", &[]);
    post.put_from("Sent", "Ben <ben@example.test>", 2, "Re: Lunch", &[1]);
    let third = post.put("INBOX", 3, "Re: Lunch", &[1]);
    post.put_from("Junk", "Anna <evil@example.test>", 4, "Re: Lunch", &[1]);
    post.put_from("Drafts", "Ben <ben@example.test>", 5, "Re: Lunch", &[1]);
    let sixth = post.put("INBOX", 6, "Re: Lunch", &[1]);
    post.sort();
    post.move_to("INBOX", third, "Trash");
    let open = |folder: &str, alone, uid| conversation(post.at(), folder, alone, uid).unwrap().1;
    let members = open("INBOX", false, first).unwrap();
    let all = [("INBOX", 1), ("Sent", 2), ("Drafts", 5), ("INBOX", 6)];
    assert_eq!(dates(&members), all);
    assert_eq!(members[1].from, "Ben <ben@example.test>");
    assert_eq!(
        (&*members[1].subject, &*members[1].preview),
        ("Re: Lunch", "2")
    );

    // From Trash, that folder is part of it, and Junk is not.
    let members = open("Trash", false, 1).unwrap();
    assert_eq!(dates(&members).len(), 5);
    assert!(dates(&members).contains(&("Trash", 3)));
    // Of a shared folder, nothing else is told.
    assert_eq!(
        dates(&open("INBOX", true, sixth).unwrap()),
        [("INBOX", 1), ("INBOX", 6)]
    );
    assert_eq!(open("INBOX", false, 99), None);
    assert_eq!(open("INBOX", false, u64::MAX), None);
    assert!(conversation(post.at(), "Nowhere", false, 1).is_err());

    // The row says the same: a draft is a message, but nobody wrote it yet.
    let row = |alone| {
        let (_, page) = newest_conversations(post.at(), "INBOX", alone, 0, 9).unwrap();
        page.rows[0].1.clone().unwrap()
    };
    assert_eq!((row(false).count, row(false).senders), (4, 2));
    assert_eq!((row(true).count, row(true).senders), (2, 1));
    assert_eq!(
        row(false).people,
        ["Anna <anna@example.test>", "Ben <ben@example.test>"].map(String::from)
    );
}

/// A copy belongs to the conversation from the start, and is shown once: the
/// one in the folder that is open.
#[test]
fn a_copy_is_no_other_message() {
    let post = Post::new();
    post.put("INBOX", 1, "Lunch", &[]);
    let second = post.put("INBOX", 2, "Re: Lunch", &[1]);
    post.sort();
    for folder in ["Archive", "INBOX"] {
        transfer_messages_by_uid(&post.root, D, L, "INBOX", &[second], folder, false).unwrap();
    }
    assert_leading(&db(&post.root));
    assert!(!any_unsorted(&db(&post.root)).unwrap());
    let row = post.page("INBOX").rows[0].1.clone().unwrap();
    assert_eq!((row.count, &row.uids[..]), (2, &[3, 2, 1][..]));
    let members = conversation(post.at(), "INBOX", false, second)
        .unwrap()
        .1
        .unwrap();
    assert_eq!((dates(&members).len(), members[1].uid), (2, second));
    let members = conversation(post.at(), "Archive", false, 1)
        .unwrap()
        .1
        .unwrap();
    assert_eq!(dates(&members), [("INBOX", 1), ("Archive", 2)]);
}

/// As many programs import mail: with the date of today for all.
#[test]
fn what_arrived_in_the_same_second_goes_by_the_date_it_was_sent() {
    let post = Post::new();
    for (folder, name, sent) in [
        ("INBOX", "c", "Wed, 03 Jan 2024 10:00:00 +0000"),
        ("Archive", "b", "Tue, 02 Jan 2024 10:00:00 +0000"),
        ("INBOX", "a", "Mon, 01 Jan 2024 10:00:00 +0000"),
    ] {
        let data = format!(
            "From: {name} <{name}@example.test>\r\nSubject: Lunch\r\nDate: {sent}\r\n\
             Message-ID: <{name}@x>\r\nReferences: <first@x>\r\n\r\n{name}"
        );
        let at = Some((7, 0));
        append_message_with_internal_date(&post.root, D, L, folder, data.as_bytes(), vec![], at)
            .unwrap();
    }
    post.sort();
    let (_, members) = conversation(post.at(), "INBOX", false, 1).unwrap();
    let from = |from: &str| from.chars().next().unwrap();
    let order = members
        .unwrap()
        .iter()
        .map(|one| from(&one.from))
        .collect::<String>();
    assert_eq!(order, "abc");
    let page = post.page("INBOX");
    let (message, Some(row)) = &page.rows[0] else {
        panic!("not sorted");
    };
    let people = row.people.iter().map(|one| from(one)).collect::<String>();
    assert_eq!(people, "abc");
    // The one that stands for all is where the list has it.
    assert_eq!((message.uid, &row.uids[..]), (2, &[2, 1][..]));
}

#[test]
fn a_row_names_who_began_and_who_wrote_last() {
    let post = Post::new();
    for (date, name) in (1..).zip(["ann", "bob", "cat", "dan", "eve", "bob", "ANN"]) {
        let from = format!("{name} <{name}@example.test>");
        post.put_from(
            "INBOX",
            &from,
            date,
            "Lunch",
            if date == 1 { &[] } else { &[1] },
        );
    }
    post.sort();
    let row = post.page("INBOX").rows[0].1.clone().unwrap();
    let names = row.people.iter().map(|one| &one[..3]).collect::<Vec<_>>();
    assert_eq!((row.senders, names), (5, vec!["ann", "dan", "eve", "bob"]));
}

/// What always goes under the same Message-ID fills one conversation after the
/// other, whatever end it is sorted from.
#[test]
fn an_endless_conversation_is_split() {
    let many = MAX_MESSAGES as i64;
    let post = Post::new();
    for date in 1..=3 * many + 5 {
        post.put("INBOX", date, "Disk is full", &[9999]);
    }
    sort_all(&post.root, D, L);
    let page = post.page("INBOX");
    let sizes = || {
        let page = post.page("INBOX");
        let row = |(_, row): &(Message, Option<Conversation>)| row.as_ref().unwrap().count;
        page.rows.iter().map(row).collect::<Vec<_>>()
    };
    assert_eq!(sizes(), [MAX_MESSAGES, MAX_MESSAGES, MAX_MESSAGES, 5]);
    assert_eq!(page.rows[1].0.internaldate, 2 * many + 5);
    for date in 1001..=1002 {
        post.put("INBOX", date, "Disk is full", &[9999]);
        post.sort();
    }
    assert_eq!(sizes(), [2, MAX_MESSAGES, MAX_MESSAGES, MAX_MESSAGES, 5]);

    // Two that are too large for one stay two when they are joined.
    post.put("INBOX", 2000, "Disk is full", &[9999, 8888]);
    for date in 2001..=2000 + many {
        post.put("INBOX", date, "Disk is full", &[7777]);
    }
    post.sort();
    post.put("INBOX", 3000, "Disk is full", &[7777, 9999]);
    post.sort();
    assert!(
        sizes().iter().all(|size| *size <= MAX_MESSAGES),
        "{:?}",
        sizes()
    );
    assert_eq!(sizes().iter().sum::<usize>() as i64, 4 * many + 9);
}

/// Pages and rows are what reading every message gives, whatever happened.
#[test]
fn pages_equal_those_from_reading_everything() {
    let rounds = std::env::var("RMAIL_TEST_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(5);
    for seed in 100..100 + rounds {
        let mut mailbox = Mailbox::new(seed);
        let root = mailbox.root.clone();
        for _ in 0..8 {
            for _ in 0..8 {
                mailbox.change();
                if mailbox.dice.roll(4) == 0 {
                    let folder = *mailbox.dice.pick(FOLDERS);
                    assert!(sort_new(&root, D, L, folder).unwrap());
                }
                assert_leading(&db(&root));
            }
            for folder in FOLDERS {
                check_pages(&mut mailbox, &root, folder);
            }
            assert_related(&root);
        }
    }
}

fn check_pages(mailbox: &mut Mailbox, root: &Path, folder: &str) {
    let (_, mut all) = load_folder(root, D, L, folder).unwrap();
    all.sort_by_key(|message| std::cmp::Reverse((message.internaldate, message.uid)));
    let conn = db(root);
    let of = |message: &Message| -> Option<i64> {
        conn.query_row(
            "SELECT conversation_id FROM messages WHERE filename = ?1 AND uid = ?2",
            params![
                message.path.file_name().unwrap().to_str().unwrap(),
                message.uid as i64
            ],
            |row| row.get(0),
        )
        .unwrap()
    };
    let mut expected: Vec<(Option<i64>, Vec<&Message>)> = Vec::new();
    for message in &all {
        let id = of(message);
        match expected
            .iter_mut()
            .find(|(other, _)| id.is_some() && *other == id)
        {
            Some((_, messages)) => messages.push(message),
            None => expected.push((id, vec![message])),
        }
    }
    let (offset, limit) = (mailbox.dice.roll(expected.len() + 2), mailbox.dice.roll(9));
    let (_, page) = newest_conversations((root, D, L), folder, true, offset, limit).unwrap();
    assert_eq!(page.total, expected.len());
    let expected = expected.iter().skip(offset).take(limit).collect::<Vec<_>>();
    assert_eq!(page.rows.len(), expected.len());
    for ((message, row), (id, messages)) in page.rows.iter().zip(expected) {
        assert_eq!(message, messages[0]);
        assert_eq!(row.as_ref().map(|row| row.id), *id);
        let Some(row) = row else { continue };
        let with = |flag: &str, has: bool| {
            let has = |m: &&&Message| m.flags.iter().any(|f| f.eq_ignore_ascii_case(flag)) == has;
            messages
                .iter()
                .filter(has)
                .map(|m| m.uid)
                .collect::<Vec<_>>()
        };
        assert_eq!(row.uids, messages.iter().map(|m| m.uid).collect::<Vec<_>>());
        assert_eq!(row.unseen, with("\\Seen", false));
        assert_eq!(row.flagged, with("\\Flagged", true));
        let emails = messages.iter().map(|m| &m.email_id).collect::<HashSet<_>>();
        assert_eq!(row.count, emails.len());
        let (_, shown) = conversation((root, D, L), folder, true, message.uid).unwrap();
        assert_eq!(shown.unwrap().len(), row.count);
    }
}

/// Of two sorted messages where one names the other, either both have the same
/// conversation or they are about something else.
fn assert_related(root: &Path) {
    let conn = db(root);
    let mut found: Vec<(i64, String, String, Vec<String>)> = Vec::new();
    for folder in FOLDERS {
        for message in load_folder(root, D, L, folder).unwrap().1 {
            let summary = store::summarize(&std::fs::read(&message.path).unwrap());
            let id: Option<i64> = conn
                .query_row(
                    "SELECT conversation_id FROM messages WHERE email_id = ?1",
                    [&message.email_id],
                    |row| row.get(0),
                )
                .unwrap();
            if let Some(id) = id {
                found.push((
                    id,
                    topic(&summary.subject),
                    summary.message_id.unwrap_or_default(),
                    summary.refs,
                ));
            }
        }
    }
    for (id, topic, _, refs) in &found {
        for (other, other_topic, message_id, _) in &found {
            if id == other {
                assert_eq!(topic, other_topic);
            } else if topic == other_topic {
                assert!(!refs.contains(message_id), "{refs:?}");
            }
        }
    }
}

/// A message whose file is gone or cannot be read stands for itself.
#[test]
fn a_message_that_cannot_be_read_is_not_tried_forever() {
    let post = Post::new();
    post.put("INBOX", 1, "Lunch", &[]);
    let conn = db(&post.root);
    let dir = mailbox_dir(&post.root, D, L, "INBOX").unwrap();
    let (_, all) = load_folder(&post.root, D, L, "INBOX").unwrap();
    let name = all[0].path.file_name().unwrap();
    let conn_waiting = |conn: &Connection| unsorted(conn, None, 9).unwrap();
    let waiting = conn_waiting(&conn);
    let account = Account {
        root: &post.root,
        domain: D,
        localpart: L,
    };
    // Renamed since it was looked for: the next time finds it.
    conn.execute("UPDATE messages SET subdir = 'cur'", [])
        .unwrap();
    std::fs::rename(dir.join("new").join(name), dir.join("aside")).unwrap();
    assert_eq!(sort(&conn, &account, &waiting, None).unwrap(), 0);
    // Nothing else can be said about it.
    let waiting = conn_waiting(&conn);
    assert_eq!(sort(&conn, &account, &waiting, None).unwrap(), 1);
    assert!(!any_unsorted(&conn).unwrap());
    // Sorted already, by somebody else.
    assert_eq!(sort(&conn, &account, &waiting, None).unwrap(), 0);
}

/// Hostile headers cost no more than what is read of them.
#[test]
fn more_references_than_anybody_needs_are_left_out() {
    let ids = (0..200_000)
        .map(|id| format!("<{id}@x> "))
        .collect::<String>();
    let data = format!("References: {ids}<{}@x>\r\n\r\n", "y".repeat(5_000));
    let started = Instant::now();
    let refs = store::summarize(data.as_bytes()).refs;
    assert!(started.elapsed().as_secs() < 20);
    assert_eq!(refs.len(), 199);
    assert_eq!(refs.last().unwrap(), "199999@x");
}

#[test]
fn a_deleted_account_is_not_sorted() {
    let post = Post::new();
    let uid = post.put("INBOX", 1, "Lunch", &[]);
    sort_all(&post.root, D, L);
    delete_messages_by_uid(&post.root, D, L, "INBOX", &[uid]).unwrap();
    assert_eq!(post.page("INBOX").total, 0);
    std::fs::remove_dir_all(post.root.join(D)).unwrap();
    assert_eq!(sort_batch(&post.root, D, L).unwrap(), 0);
    assert!(!post.root.join(D).exists());
}

/// Whoever looks at a list does not wait for somebody who writes.
#[test]
fn a_busy_account_is_sorted_later() {
    let post = Post::new();
    post.put("INBOX", 1, "Lunch", &[]);
    let writer = db(&post.root);
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    let error = sort_new(&post.root, D, L, "INBOX").unwrap_err();
    assert!(crate::sqlite_pool::is_busy(&error), "{error:#}");
    assert!(started.elapsed().as_secs() < 30);
    writer.execute_batch("COMMIT").unwrap();
    post.sort();
}
