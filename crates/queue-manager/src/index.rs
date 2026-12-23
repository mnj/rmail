//! Which queued message is delivered next, without reading the whole queue.
//!
//! The queue is a directory of files, and stays the only truth: producers
//! rename messages into it, administrators change and delete them, several
//! workers (perhaps of different versions) may claim from it, and anyone can
//! put a file there or take one away by hand. [`QueueIndex`] is one worker's
//! memory of what it read there: each message's priority, age, next attempt
//! and destination, sorted so that the next one is found without a search.
//! Nothing is stored, so there is nothing to repair after a crash.
//!
//! The memory may be out of date at any moment, and is treated that way:
//!
//! - **A message is claimed as its files are, not as they were.** Its control
//!   record and recipient are read again under the spool lock. When they
//!   changed, the message takes its new place in the order and the search
//!   goes on; when it is gone, it is forgotten.
//! - **Changes are found by listing the directory again.** That reads names
//!   and the control records' file times, and opens only what is new or
//!   changed. It happens when the directory's own timestamp changed, once more
//!   [`SETTLE`] later (another file can arrive within the resolution of that
//!   timestamp), and every [`RELIST`] in any case, for a record that was
//!   edited in place, which its directory does not show. Only the record is
//!   compared: a message file replaced under the name it had keeps its place
//!   until it is claimed, which reads it again. rMail writes a message once.
//! - **A listing that fails changes nothing.** The messages known so far can
//!   still be claimed, and the directory is listed again [`UNREADABLE_PAUSE`]
//!   later.
//! - **Listing takes at most a tenth of the time.** In a busy queue the
//!   directory changes with every message. After a listing the index rests ten
//!   times as long as it took, but no longer than [`MAX_PAUSE`]: with a
//!   hundred messages it is never more than a few milliseconds behind, with
//!   50,000 about a second. [`QueueIndex::look_again`] tells the worker when
//!   to come back, so nothing waits for longer than that.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use anyhow::{Context, Result};
use rmail_common::etrn;
use rmail_common::outbound::{QueueControl, control_path_for_eml};

use crate::spool::lock_spool;
use crate::{count_inflight_by_domain, find_json_for_eml, make_due, move_pair, now_seconds};

/// How long a directory can change again without its timestamp moving. The
/// coarsest file system has steps of 2 seconds (FAT); the rest is a margin.
const SETTLE: Duration = Duration::from_secs(3);
/// How long a control record edited in place may go unnoticed.
const RELIST: Duration = Duration::from_secs(60);
/// The longest pause between two listings of a queue that keeps changing.
const MAX_PAUSE: Duration = Duration::from_secs(5);
/// The pause after a listing that failed, perhaps for want of file handles.
const UNREADABLE_PAUSE: Duration = Duration::from_secs(1);
/// How often an idle worker looks at the queue.
const POLL: Duration = Duration::from_secs(5);

/// The order of delivery: priority, then age. The name decides between equals
/// and starts with the time the message was queued.
type Rank = (Reverse<i32>, i64, Arc<OsStr>);

/// A queued message as its files say.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Message {
    rank: Rank,
    next_try: Option<i64>,
    /// The recipient's domain; empty when the message names no recipient.
    domain: Arc<str>,
}

struct Known {
    message: Message,
    record: Option<Stamp>,
    /// The last listing that saw it.
    listing: u64,
}

/// What tells one version of a control record from another: inode, size, and
/// modification and change time.
type Stamp = (u64, u64, (i64, i64), (i64, i64));

struct Listing {
    generation: Option<u64>,
    at: Instant,
    took: Duration,
    /// The directory could not be read, or not to its end.
    failed: bool,
    /// An earlier listing, at least [`SETTLE`] before, saw the same generation.
    settled: bool,
}

/// One worker's view of the queue; see the module documentation.
pub struct QueueIndex {
    maildrop: PathBuf,
    queue: PathBuf,
    known: HashMap<Arc<OsStr>, Known>,
    /// Messages waiting for their next attempt, by when that is.
    waiting: BTreeSet<(i64, Arc<OsStr>)>,
    /// Messages that can go now, per destination.
    ready: HashMap<Arc<str>, BTreeSet<Rank>>,
    /// The first message of each destination in `ready`. Destinations at their
    /// limit are skipped here in one step, however many messages wait for them.
    heads: BTreeSet<(Rank, Arc<str>)>,
    last: Option<Listing>,
    listings: u64,
    /// Files opened so far, for tests.
    #[cfg(test)]
    pub(crate) opened: usize,
    /// Listings fail after this many entries, for tests.
    #[cfg(test)]
    fail_after: Option<usize>,
}

impl QueueIndex {
    /// An index of the queue in `maildrop_dir`. The first claim reads all of it.
    pub fn new(maildrop_dir: &Path) -> Self {
        Self {
            maildrop: maildrop_dir.to_path_buf(),
            queue: maildrop_dir.join("queue"),
            known: HashMap::new(),
            waiting: BTreeSet::new(),
            ready: HashMap::new(),
            heads: BTreeSet::new(),
            last: None,
            listings: 0,
            #[cfg(test)]
            opened: 0,
            #[cfg(test)]
            fail_after: None,
        }
    }

    /// Claim the next message that is due and whose destination has fewer than
    /// `per_destination_limit` deliveries under way, by moving it to
    /// `inflight`. Returns the paths of its message and control files there.
    pub fn claim(&mut self, per_destination_limit: usize) -> Result<Option<(PathBuf, PathBuf)>> {
        let inflight_dir = self.maildrop.join("inflight");
        fs::create_dir_all(&inflight_dir)
            .with_context(|| format!("creating inflight dir {inflight_dir:?}"))?;
        if self.listing_wanted() && self.pause_left().is_zero() {
            self.list();
        }
        let now = now_seconds();
        self.wake(now);
        let inflight = count_inflight_by_domain(&self.maildrop)?;
        // Messages that could not be moved; the next claim tries them again.
        let mut stuck = Vec::new();
        let mut claimed = None;
        while let Some(name) = self.next(&inflight, per_destination_limit) {
            let eml = self.queue.join(&*name);
            let _lock = lock_spool(&self.maildrop)?;
            let Some((message, record)) = self.read(&name) else {
                self.forget(&name); // claimed, moved or deleted since it was listed
                continue;
            };
            let due = message.next_try.is_none_or(|next| next <= now);
            if !due || self.known[&name].message != message {
                self.put(name, message, record, now);
                continue;
            }
            let sidecar = find_json_for_eml(&eml);
            let destination = inflight_dir.join(&*name);
            match move_pair(&eml, sidecar.as_deref(), &destination, false) {
                Ok(control) => {
                    self.forget(&name);
                    claimed = Some((destination, control));
                    break;
                }
                // Contention or an incomplete competing claim.
                Err(_) => {
                    self.forget(&name);
                    stuck.push((name, message, record));
                }
            }
        }
        for (name, message, record) in stuck {
            self.put(name, message, record, now);
        }
        Ok(claimed)
    }

    /// Start a queue run for each ETRN node (RFC 1985): queued messages for
    /// it that wait for a retry become due now. Attempts are left alone, so a
    /// run never extends a message's life. Returns the messages made due.
    pub fn start_queue_runs(&mut self, nodes: &[etrn::Node]) -> Result<usize> {
        if nodes.is_empty() {
            return Ok(0);
        }
        self.list();
        let now = now_seconds();
        self.wake(now);
        let waiting = self
            .waiting
            .iter()
            .map(|(_, name)| name)
            .filter(|name| {
                let domain = &self.known[*name].message.domain;
                !domain.is_empty() && nodes.iter().any(|node| node.matches(domain))
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut started = 0;
        for name in waiting {
            if make_due(&self.maildrop, &self.queue.join(&*name), now)? {
                started += 1;
            }
            match self.read(&name) {
                Some((message, record)) => self.put(name, message, record, now),
                None => self.forget(&name),
            }
        }
        Ok(started)
    }

    /// How long after a claim that found nothing the next one may find
    /// something, unless a delivery ends before.
    pub fn look_again(&self) -> Duration {
        if self.listing_wanted() {
            self.pause_left().clamp(Duration::from_millis(1), POLL)
        } else {
            POLL
        }
    }

    /// Whether the queue may hold something this index does not know.
    fn listing_wanted(&self) -> bool {
        let Some(last) = &self.last else {
            return true;
        };
        let age = last.at.elapsed();
        last.failed
            || (age >= SETTLE && !last.settled)
            || age >= RELIST
            || generation(&self.queue) != last.generation
    }

    fn pause_left(&self) -> Duration {
        self.last.as_ref().map_or(Duration::ZERO, |last| {
            let rested = last.at.elapsed().saturating_sub(last.took);
            let pause = match last.failed {
                true => UNREADABLE_PAUSE,
                false => (last.took * 10).min(MAX_PAUSE),
            };
            pause.saturating_sub(rested)
        })
    }

    /// Bring the index in step with the directory.
    fn list(&mut self) {
        let at = Instant::now();
        // Read before the listing: a file that arrives later changes it.
        let generation = generation(&self.queue);
        let now = now_seconds();
        self.listings += 1;
        let listing = self.listings;
        let failed = self.list_entries(listing, now).is_err();
        if !failed {
            let gone = self
                .known
                .iter()
                .filter(|(_, known)| known.listing != listing)
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>();
            for name in gone {
                self.forget(&name);
            }
        }
        let settled = !failed
            && self.last.as_ref().is_some_and(|last| {
                !last.failed
                    && last.generation == generation
                    && (last.settled || at - last.at >= SETTLE)
            });
        self.last = Some(Listing {
            generation,
            at,
            took: at.elapsed(),
            failed,
            settled,
        });
    }

    /// Take in what is new or changed in the directory, and mark all that is
    /// there as seen by this `listing`.
    fn list_entries(&mut self, listing: u64, now: i64) -> io::Result<()> {
        let entries = match fs::read_dir(&self.queue) {
            Ok(entries) => entries,
            // Before the first message there is no queue.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        #[cfg(test)]
        let mut left = self.fail_after;
        for entry in entries {
            #[cfg(test)]
            if let Some(left) = &mut left {
                *left = left
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("too many open files"))?;
            }
            let entry = entry?;
            let name = entry.file_name();
            if Path::new(&name).extension() != Some(OsStr::new("eml")) {
                continue;
            }
            let is_file = match entry.file_type() {
                Ok(kind) if kind.is_symlink() => entry.path().is_file(),
                Ok(kind) => kind.is_file(),
                Err(_) => false,
            };
            if !is_file {
                continue;
            }
            if let Some(known) = self.known.get_mut(name.as_os_str())
                && known.record == stamp(&control_path_for_eml(&self.queue.join(&name)))
            {
                known.listing = listing;
                continue;
            }
            let name: Arc<OsStr> = name.into();
            if let Some((message, record)) = self.read(&name) {
                self.put(name, message, record, now);
            }
        }
        Ok(())
    }

    /// Read a message's place in the queue from its files, or `None` when it
    /// is not there. A control record that is missing or damaged counts as a
    /// new one: the message is due.
    fn read(&mut self, name: &Arc<OsStr>) -> Option<(Message, Option<Stamp>)> {
        #[cfg(test)]
        {
            self.opened += 1;
        }
        let eml = self.queue.join(&**name);
        let metadata = fs::metadata(&eml).ok().filter(fs::Metadata::is_file)?;
        let sidecar = control_path_for_eml(&eml);
        // The stamp comes first: a record replaced after this gets another.
        let record = stamp(&sidecar);
        let control = fs::read(&sidecar)
            .ok()
            .and_then(|data| serde_json::from_slice::<QueueControl>(&data).ok())
            .unwrap_or_else(|| QueueControl::default_with_timestamp(0));
        let created_at = match control.created_at {
            0 => metadata
                .modified()
                .ok()
                .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |age| age.as_secs() as i64),
            created_at => created_at,
        };
        let recipient = crate::read_envelope_to(&eml).ok().flatten();
        let domain = recipient
            .as_deref()
            .and_then(|recipient| recipient.rsplit_once('@'))
            .map(|(_, domain)| domain.to_lowercase())
            .unwrap_or_default();
        // Messages to one destination share its name.
        let domain = match self.ready.get_key_value(domain.as_str()) {
            Some((shared, _)) => shared.clone(),
            None => domain.into(),
        };
        let message = Message {
            rank: (Reverse(control.priority), created_at, name.clone()),
            next_try: control.next_try,
            domain,
        };
        Some((message, record))
    }

    fn put(&mut self, name: Arc<OsStr>, message: Message, record: Option<Stamp>, now: i64) {
        self.forget(&name);
        match message.next_try.filter(|next| *next > now) {
            Some(next) => {
                self.waiting.insert((next, name.clone()));
            }
            None => self.make_ready(&message),
        }
        let listing = self.listings;
        self.known.insert(
            name,
            Known {
                message,
                record,
                listing,
            },
        );
    }

    fn forget(&mut self, name: &Arc<OsStr>) {
        let Some(Known { message, .. }) = self.known.remove(name) else {
            return;
        };
        if let Some(next) = message.next_try
            && self.waiting.remove(&(next, name.clone()))
        {
            return;
        }
        self.change_ready(&message.domain, |ranks| {
            ranks.remove(&message.rank);
        });
    }

    fn make_ready(&mut self, message: &Message) {
        self.change_ready(&message.domain, |ranks| {
            ranks.insert(message.rank.clone());
        });
    }

    /// Change the messages ready for `domain`, and `heads` with them.
    fn change_ready(&mut self, domain: &Arc<str>, change: impl FnOnce(&mut BTreeSet<Rank>)) {
        let ranks = self.ready.entry(domain.clone()).or_default();
        let before = ranks.first().cloned();
        change(ranks);
        let after = ranks.first().cloned();
        if before != after {
            if let Some(before) = before {
                self.heads.remove(&(before, domain.clone()));
            }
            match after {
                Some(after) => {
                    self.heads.insert((after, domain.clone()));
                }
                None => {
                    self.ready.remove(domain);
                }
            }
        }
    }

    /// Messages whose next attempt is due by `now` can go.
    fn wake(&mut self, now: i64) {
        while self.waiting.first().is_some_and(|(next, _)| *next <= now) {
            let (_, name) = self.waiting.pop_first().expect("there is a first one");
            let message = self.known[&name].message.clone();
            self.make_ready(&message);
        }
    }

    fn next(&self, inflight: &HashMap<String, usize>, limit: usize) -> Option<Arc<OsStr>> {
        self.heads
            .iter()
            .find(|(_, domain)| inflight.get(&**domain).copied().unwrap_or(0) < limit)
            .map(|((_, _, name), _)| name.clone())
    }
}

/// Changes whenever a file enters or leaves the directory; `None` when it
/// cannot be read.
fn generation(dir: &Path) -> Option<u64> {
    let metadata = fs::metadata(dir).ok()?;
    let mut hasher = DefaultHasher::new();
    (metadata.dev(), metadata.len(), stamp_of(&metadata)).hash(&mut hasher);
    Some(hasher.finish())
}

fn stamp(path: &Path) -> Option<Stamp> {
    fs::metadata(path).ok().as_ref().map(stamp_of)
}

fn stamp_of(metadata: &fs::Metadata) -> Stamp {
    (
        metadata.ino(),
        metadata.len(),
        (metadata.mtime(), metadata.mtime_nsec()),
        (metadata.ctime(), metadata.ctime_nsec()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{move_message_and_control, write_control_atomic};

    struct Queue {
        _dir: tempfile::TempDir,
        maildrop: PathBuf,
    }

    impl Queue {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let maildrop = dir.path().join("outbound/maildrop");
            fs::create_dir_all(maildrop.join("queue")).unwrap();
            fs::create_dir_all(maildrop.join("inflight")).unwrap();
            Self {
                _dir: dir,
                maildrop,
            }
        }

        fn index(&self) -> QueueIndex {
            QueueIndex::new(&self.maildrop)
        }

        fn path(&self, spool: &str, name: &str) -> PathBuf {
            self.maildrop.join(spool).join(name)
        }

        /// Write a message as a producer or a person does: with or without a
        /// control record.
        fn add(&self, name: &str, domain: &str, control: Option<&QueueControl>) {
            let eml = self.path("queue", name);
            if let Some(control) = control {
                fs::write(
                    control_path_for_eml(&eml),
                    serde_json::to_vec(control).unwrap(),
                )
                .unwrap();
            }
            fs::write(&eml, format!("X-RMail-Envelope-To: a@{domain}\r\n\r\nx")).unwrap();
        }

        /// The message the queue's files ask for, found by reading them all
        /// for every claim, as the worker did before there was an index.
        fn expected(&self, limit: usize) -> Option<(i32, i64, bool)> {
            let now = now_seconds();
            let inflight = count_inflight_by_domain(&self.maildrop).unwrap();
            let mut due = Vec::new();
            for entry in fs::read_dir(self.maildrop.join("queue")).unwrap() {
                let eml = entry.unwrap().path();
                if eml.extension().is_none_or(|extension| extension != "eml") {
                    continue;
                }
                let control = fs::read(control_path_for_eml(&eml))
                    .ok()
                    .and_then(|data| serde_json::from_slice::<QueueControl>(&data).ok());
                let made = control.as_ref().map_or(0, |control| control.created_at);
                let has_time = made != 0;
                let priority = control.as_ref().map_or(0, |control| control.priority);
                let next = control.and_then(|control| control.next_try);
                let recipient = crate::read_envelope_to(&eml).unwrap().unwrap();
                let domain = recipient.rsplit_once('@').unwrap().1.to_string();
                let created = if has_time {
                    made
                } else {
                    fs::metadata(&eml).unwrap().mtime()
                };
                if next.is_none_or(|next| next <= now)
                    && inflight.get(&domain).copied().unwrap_or(0) < limit
                {
                    due.push((Reverse(priority), created, has_time));
                }
            }
            due.sort();
            due.first()
                .map(|(Reverse(priority), created, has_time)| (*priority, *created, *has_time))
        }
    }

    fn control(priority: i32, created_at: i64, next_try: Option<i64>) -> QueueControl {
        let mut control = QueueControl::new(priority);
        control.created_at = created_at;
        control.next_try = next_try;
        control
    }

    fn name_of(claimed: &(PathBuf, PathBuf)) -> String {
        claimed.0.file_name().unwrap().to_str().unwrap().to_string()
    }

    /// Let time pass for the index.
    fn age(index: &mut QueueIndex, by: Duration) {
        if let Some(last) = &mut index.last {
            last.at -= by;
        }
    }

    fn consistent(index: &QueueIndex) {
        let ready = index.ready.values().map(BTreeSet::len).sum::<usize>();
        assert_eq!(ready + index.waiting.len(), index.known.len());
        assert!(index.ready.values().all(|ranks| !ranks.is_empty()));
        let heads = index
            .ready
            .iter()
            .map(|(domain, ranks)| (ranks.first().unwrap().clone(), domain.clone()))
            .collect::<BTreeSet<_>>();
        assert_eq!(heads, index.heads);
    }

    /// Two workers with an index each claim what a worker that reads the whole
    /// queue would, while messages are queued, dropped in by hand, retried,
    /// changed, damaged and deleted at random.
    #[test]
    fn claims_are_those_of_a_worker_that_reads_everything() {
        for seed in 0..20 {
            // A linear congruential generator is random enough here.
            let mut state: u64 = seed;
            let mut random = |below: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 33) as usize % below
            };
            let queue = Queue::new();
            let mut workers = [queue.index(), queue.index()];
            let mut queued: Vec<String> = Vec::new();
            let mut inflight: Vec<String> = Vec::new();
            for step in 0..300 {
                let far = now_seconds() + 10_000;
                let record = control(
                    random(3) as i32 - 1,
                    1_000 + random(1_000) as i64,
                    [None, Some(5), Some(far)][random(3)],
                );
                let domain = ["a.test", "b.test", "c.test"][random(3)];
                let picked = random(queued.len().max(1));
                match random(10) {
                    0..=3 => {
                        let name = format!("{step:04}.eml");
                        queue.add(&name, domain, (step % 5 != 0).then_some(&record));
                        queued.push(name);
                    }
                    4 if !queued.is_empty() => {
                        let name = queued.swap_remove(picked);
                        fs::remove_file(queue.path("queue", &name)).unwrap();
                        let _ = fs::remove_file(queue.path("queue", &format!("{name}.json")));
                    }
                    5 if !queued.is_empty() => {
                        let json = queue.path("queue", &format!("{}.json", queued[picked]));
                        write_control_atomic(&json, &record).unwrap();
                    }
                    6 if !queued.is_empty() => {
                        // Edited in place, sometimes badly.
                        let json = queue.path("queue", &format!("{}.json", queued[picked]));
                        let text = serde_json::to_string(&record).unwrap();
                        let keep = if step % 2 == 0 { text.len() } else { 10 };
                        fs::write(json, &text[..keep]).unwrap();
                    }
                    7 if !inflight.is_empty() => {
                        // A delivery ends: sent, or back for a retry.
                        let name = inflight.swap_remove(random(inflight.len()));
                        let eml = queue.path("inflight", &name);
                        if step % 3 == 0 {
                            write_control_atomic(&control_path_for_eml(&eml), &record).unwrap();
                            move_message_and_control(&eml, &queue.path("queue", &name)).unwrap();
                            queued.push(name);
                        } else {
                            fs::remove_file(control_path_for_eml(&eml)).unwrap();
                            fs::remove_file(eml).unwrap();
                        }
                    }
                    _ => {}
                }
                let worker = &mut workers[random(2)];
                age(worker, RELIST);
                let expected = queue.expected(2);
                let claimed = worker.claim(2).unwrap();
                consistent(worker);
                assert_eq!(
                    claimed.is_some(),
                    expected.is_some(),
                    "seed {seed} step {step}"
                );
                if let (Some(claimed), Some((priority, created_at, has_time))) = (claimed, expected)
                {
                    let record = fs::read(&claimed.1).unwrap();
                    if let Ok(record) = serde_json::from_slice::<QueueControl>(&record)
                        && has_time
                    {
                        assert_eq!((record.priority, record.created_at), (priority, created_at));
                    }
                    let name = name_of(&claimed);
                    queued.retain(|queued| *queued != name);
                    inflight.push(name);
                }
            }
        }
    }

    #[test]
    fn workers_and_producers_together_claim_every_message_once() {
        const MESSAGES: usize = 300;
        let queue = Queue::new();
        let root = queue.maildrop.parent().unwrap().parent().unwrap();
        let claimed = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for producer in 0..2 {
                scope.spawn(move || {
                    for number in 0..MESSAGES / 2 {
                        let to = format!("{number}@d{}.test", number % (7 + producer));
                        rmail_common::outbound::queue_outbound(root, &to, b"x", None).unwrap();
                    }
                });
            }
            for _ in 0..3 {
                scope.spawn(|| {
                    let mut index = queue.index();
                    let mut idle = 0;
                    while idle < 200 {
                        let Some((eml, json)) = index.claim(50).unwrap() else {
                            idle += 1;
                            std::thread::sleep(index.look_again().min(Duration::from_millis(20)));
                            continue;
                        };
                        idle = 0;
                        let record = fs::read(&json).unwrap();
                        serde_json::from_slice::<QueueControl>(&record).unwrap();
                        claimed.lock().unwrap().push(eml.clone());
                        fs::remove_file(json).unwrap();
                        fs::remove_file(eml).unwrap();
                    }
                });
            }
        });
        let mut claimed = claimed.into_inner().unwrap();
        claimed.sort();
        assert_eq!(claimed.len(), MESSAGES);
        claimed.dedup();
        assert_eq!(claimed.len(), MESSAGES);
        let left = fs::read_dir(queue.maildrop.join("queue")).unwrap().count();
        assert_eq!(left, 0);
    }

    #[test]
    fn a_claim_opens_as_many_messages_however_long_the_queue_is() {
        let queue = Queue::new();
        for number in 0..1_000 {
            let next = (number % 2 == 0).then(|| now_seconds() + 10_000);
            let domain = if number % 4 == 1 { "a.test" } else { "b.test" };
            let record = control(0, 1_000 + number, next);
            queue.add(&format!("{number:04}.eml"), domain, Some(&record));
        }
        let mut index = queue.index();
        assert!(index.claim(2).unwrap().is_some());
        assert_eq!(
            index.opened,
            1_000 + 1,
            "the first claim reads all, then one"
        );
        for _ in 0..3 {
            age(&mut index, RELIST);
            index.claim(2).unwrap().unwrap();
        }
        assert_eq!(index.opened, 1_004);
        // Both destinations are at their limit.
        age(&mut index, RELIST);
        assert!(index.claim(2).unwrap().is_none());
        assert_eq!(index.opened, 1_004);
        // A new message is the only one read.
        queue.add("new.eml", "c.test", None);
        age(&mut index, RELIST);
        assert_eq!(name_of(&index.claim(2).unwrap().unwrap()), "new.eml");
        assert_eq!(index.opened, 1_006);
    }

    #[test]
    fn a_message_is_claimed_as_its_files_are_now() {
        let queue = Queue::new();
        for (name, created) in [("a.eml", 1), ("b.eml", 2), ("c.eml", 3), ("d.eml", 4)] {
            queue.add(name, "a.test", Some(&control(0, created, None)));
        }
        let mut index = queue.index();
        index.list();
        // The index rests now, and does not see any of this.
        index.last.as_mut().unwrap().took = MAX_PAUSE;
        fs::remove_file(queue.path("queue", "a.eml")).unwrap();
        let later = control(0, 2, Some(now_seconds() + 10_000));
        write_control_atomic(&queue.path("queue", "b.eml.json"), &later).unwrap();
        fs::write(
            queue.path("queue", "c.eml"),
            "X-RMail-Envelope-To: a@full.test\r\n\r\n",
        )
        .unwrap();
        fs::write(
            queue.path("inflight", "x.eml"),
            "X-RMail-Envelope-To: b@full.test\r\n\r\n",
        )
        .unwrap();
        assert_eq!(name_of(&index.claim(1).unwrap().unwrap()), "d.eml");
        assert!(index.claim(1).unwrap().is_none());
        assert_eq!(index.listings, 1);
        consistent(&index);
    }

    #[test]
    fn changes_the_directory_does_not_show_are_found_in_time() {
        let queue = Queue::new();
        let mut index = queue.index();
        assert!(index.claim(1).unwrap().is_none());
        // Arrived within the resolution of the directory's timestamp.
        queue.add("a.eml", "a.test", None);
        index.last.as_mut().unwrap().generation = generation(&queue.maildrop.join("queue"));
        age(&mut index, SETTLE - Duration::from_secs(1));
        assert!(index.claim(1).unwrap().is_none());
        age(&mut index, Duration::from_secs(1));
        assert_eq!(name_of(&index.claim(1).unwrap().unwrap()), "a.eml");

        // Once two listings agree, an unchanged queue is left alone.
        let waiting = control(0, 1, Some(now_seconds() + 10_000));
        queue.add("b.eml", "b.test", Some(&waiting));
        for _ in 0..2 {
            age(&mut index, SETTLE);
            assert!(index.claim(1).unwrap().is_none());
        }
        let listings = index.listings;
        age(&mut index, SETTLE);
        assert!(index.claim(1).unwrap().is_none());
        assert_eq!(index.listings, listings);
        assert_eq!(index.look_again(), POLL);

        // Edited in place: nothing but the record itself shows it.
        let json = queue.path("queue", "b.eml.json");
        fs::write(json, serde_json::to_vec(&control(0, 1, None)).unwrap()).unwrap();
        age(&mut index, RELIST);
        assert_eq!(name_of(&index.claim(1).unwrap().unwrap()), "b.eml");
    }

    /// The index stays as it was, and the directory is not taken as seen.
    #[test]
    fn a_listing_that_fails_changes_nothing_and_is_repeated() {
        for fail_after in [0, 2] {
            let queue = Queue::new();
            let later = control(0, 5, Some(now_seconds() + 10_000));
            queue.add("a.eml", "a.test", Some(&control(0, 1, None)));
            queue.add("b.eml", "a.test", Some(&control(0, 2, None)));
            queue.add("later.eml", "a.test", Some(&later));
            let mut index = queue.index();
            index.list();
            queue.add("urgent.eml", "a.test", Some(&control(9, 3, None)));
            age(&mut index, RELIST);
            index.fail_after = Some(fail_after);
            index.list();
            consistent(&index);
            for known in ["a.eml", "b.eml", "later.eml"] {
                assert!(index.known.contains_key(OsStr::new(known)), "{known}");
            }
            // Neither at once, again and again, nor a minute later.
            let wait = index.look_again();
            assert!(wait > UNREADABLE_PAUSE / 2 && wait <= UNREADABLE_PAUSE);

            index.fail_after = None;
            age(&mut index, UNREADABLE_PAUSE);
            for name in ["urgent.eml", "a.eml", "b.eml"] {
                assert_eq!(name_of(&index.claim(9).unwrap().unwrap()), name);
            }
            assert!(index.claim(9).unwrap().is_none());
            consistent(&index);
        }
    }

    #[test]
    fn a_queue_that_keeps_changing_is_not_listed_all_the_time() {
        let queue = Queue::new();
        let mut index = queue.index();
        index.list();
        index.last.as_mut().unwrap().took = Duration::from_millis(100);
        queue.add("a.eml", "a.test", None);
        // Listed a tenth of the time, and the worker is told when.
        let wait = index.look_again();
        assert!(wait > Duration::from_millis(500) && wait <= Duration::from_secs(1));
        age(&mut index, Duration::from_millis(1_100));
        assert_eq!(index.look_again(), Duration::from_millis(1));
        assert!(index.claim(1).unwrap().is_some());
        // A very slow disk does not keep a message waiting for longer.
        index.last.as_mut().unwrap().took = Duration::from_secs(60);
        assert!(index.look_again() <= MAX_PAUSE);
    }
}
