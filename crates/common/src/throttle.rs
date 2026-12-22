//! Authentication failure throttling shared by every daemon that accepts
//! passwords.
//!
//! **Per client.** Failures are counted inside a sliding window; reaching the
//! limit locks the client out for a fixed period. IPv6 clients are grouped by
//! their /64 prefix because a single host usually controls a whole /64. An
//! account that has signed in from an address is counted apart there: a phone
//! that goes on trying one user's old password does not lock out the others
//! in the same office, nor the other way round.
//!
//! **Per account.** Guesses at one account from many addresses are slowed to
//! one per interval once there have been too many. That must not lock the
//! owner out, so it applies only to addresses the account has not signed in
//! from; callers also exempt devices that present proof of an earlier
//! sign-in, and check app passwords (which cannot be guessed) first.
//!
//! An [`Attempt`] is reserved with [`AuthThrottle::begin`] *before* the
//! password is checked, so guesses sent at the same moment count too. The
//! older `blocked_for`/`record_failure`/`reset` calls work without one.
//!
//! Idle entries are pruned so the tables cannot grow without bound.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PRUNE_THRESHOLD: usize = 4096;
/// How long an attempt waits for others from the same client to finish when
/// they could still use up its allowance.
const PENDING_WAIT: Duration = Duration::from_secs(10);
/// Failures per window that [`AuthThrottle::reset`] may forgive a client. It
/// does not know whose they were, so a sign-in to one account must not wipe
/// out guesses at others without end.
const MAX_FORGIVEN: u32 = 20;
/// Addresses remembered as an account's own.
const MAX_KNOWN_CLIENTS: usize = 16;

#[derive(Debug, Clone, Copy)]
pub struct ThrottlePolicy {
    pub max_failures: u32,
    pub window: Duration,
    pub lockout: Duration,
    /// Failures at one account from addresses it does not know, before...
    pub account_failures: u32,
    /// ...such attempts are let through only this often...
    pub account_interval: Duration,
    /// ...until there have been none for this long.
    pub account_window: Duration,
}

impl Default for ThrottlePolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            window: Duration::from_secs(10 * 60),
            lockout: Duration::from_secs(30 * 60),
            account_failures: 20,
            account_interval: Duration::from_secs(30),
            account_window: Duration::from_secs(60 * 60),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    failures: u32,
    /// Which accounts the failures were for (hashed), where that is known:
    /// signing in to one clears only its own.
    by_account: Vec<(u64, u32)>,
    /// Attempts whose password is still being checked.
    pending: u32,
    forgiven: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            by_account: Vec::new(),
            pending: 0,
            forgiven: 0,
            window_start: now,
            locked_until: None,
        }
    }

    fn locked_for(&self, now: Instant) -> Option<Duration> {
        let until = self.locked_until?;
        (until > now).then(|| until - now)
    }

    fn restart_if_over(&mut self, policy: &ThrottlePolicy, now: Instant) {
        if now.duration_since(self.window_start) > policy.window {
            self.failures = 0;
            self.by_account.clear();
            self.forgiven = 0;
            self.window_start = now;
            self.locked_until = None;
        }
    }
}

#[derive(Debug)]
struct AccountEntry {
    failures: u32,
    pending: u32,
    last_failure: Instant,
    next_slot: Instant,
    /// Clients that signed in to the account, the latest last.
    known: Vec<IpAddr>,
}

/// Whose failures are counted together: a client's, or those for one account
/// (hashed) that has signed in from there before.
type Lane = (IpAddr, Option<u64>);

#[derive(Debug)]
pub struct AuthThrottle {
    policy: ThrottlePolicy,
    entries: Mutex<HashMap<Lane, Entry>>,
    accounts: Mutex<HashMap<u64, AccountEntry>>,
    /// Account names are kept hashed: what clients type is unbounded.
    hasher: RandomState,
    settled: tokio::sync::Notify,
}

impl Default for AuthThrottle {
    fn default() -> Self {
        Self::new(ThrottlePolicy::default())
    }
}

enum Admission {
    Admitted,
    Locked(Duration),
    /// Attempts in progress would lock the client if they all failed.
    Busy,
}

impl AuthThrottle {
    pub fn new(policy: ThrottlePolicy) -> Self {
        Self {
            policy,
            entries: Mutex::default(),
            accounts: Mutex::default(),
            hasher: RandomState::new(),
            settled: tokio::sync::Notify::new(),
        }
    }

    /// Reserve an attempt for a client to sign in as `account`, or how long
    /// it has to wait. Without an address only the account limit applies.
    pub async fn begin(&self, ip: Option<IpAddr>, account: &str) -> Result<Attempt<'_>, Duration> {
        let attempt = Attempt {
            throttle: self,
            lane: None,
            account: self.hasher.hash_one(account.to_ascii_lowercase()),
            counts_for_account: false,
        };
        let Some(client) = ip.map(client_key) else {
            return Ok(attempt);
        };
        let deadline = tokio::time::Instant::now() + PENDING_WAIT;
        loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            // Listening before looking, so nothing is missed in between.
            settled.as_mut().enable();
            // Looked up each time: one waited for may have signed in.
            let lane = self.lane(client, attempt.account);
            match self.admit_at(lane, Instant::now()) {
                Admission::Admitted => {
                    return Ok(Attempt {
                        lane: Some(lane),
                        ..attempt
                    });
                }
                Admission::Locked(left) => return Err(left),
                Admission::Busy => {
                    if tokio::time::timeout_at(deadline, settled).await.is_err() {
                        return Err(PENDING_WAIT);
                    }
                }
            }
        }
    }

    /// Remaining lockout for the client, if any.
    pub fn blocked_for(&self, ip: IpAddr) -> Option<Duration> {
        self.blocked_for_at(ip, Instant::now())
    }

    pub fn record_failure(&self, ip: IpAddr) {
        self.record_failure_at((client_key(ip), None), None, Instant::now());
    }

    /// Forgive the client's failures after a sign-in, within limits (see
    /// [`Attempt::succeed`] for a sign-in that names its account).
    pub fn reset(&self, ip: IpAddr) {
        let mut entries = self.lock();
        let Some(entry) = entries.get_mut(&(client_key(ip), None)) else {
            return;
        };
        let failures = if entry.locked_until.is_some() {
            self.policy.max_failures
        } else {
            entry.failures
        };
        if entry.forgiven + failures <= MAX_FORGIVEN {
            entry.forgiven += failures;
            entry.failures = 0;
            entry.by_account.clear();
            entry.locked_until = None;
        }
    }

    pub fn tracked_clients(&self) -> usize {
        self.lock().len()
    }

    fn lane(&self, client: IpAddr, account: u64) -> Lane {
        let known = self
            .lock_accounts()
            .get(&account)
            .is_some_and(|entry| entry.known.contains(&client));
        (client, known.then_some(account))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Lane, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_accounts(&self) -> std::sync::MutexGuard<'_, HashMap<u64, AccountEntry>> {
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn blocked_for_at(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        self.lock().get(&(client_key(ip), None))?.locked_for(now)
    }

    fn admit_at(&self, lane: Lane, now: Instant) -> Admission {
        let mut entries = self.lock();
        prune(&mut entries, &self.policy, now);
        let entry = entries.entry(lane).or_insert_with(|| Entry::new(now));
        if let Some(left) = entry.locked_for(now) {
            return Admission::Locked(left);
        }
        entry.restart_if_over(&self.policy, now);
        if entry.failures + entry.pending >= self.policy.max_failures {
            return Admission::Busy;
        }
        entry.pending += 1;
        Admission::Admitted
    }

    fn admit_to_account_at(
        &self,
        account: u64,
        client: Option<IpAddr>,
        now: Instant,
    ) -> Result<bool, Duration> {
        let mut accounts = self.lock_accounts();
        if accounts.len() >= PRUNE_THRESHOLD {
            let window = self.policy.account_window;
            accounts.retain(|_, entry| {
                !entry.known.is_empty()
                    || entry.pending > 0
                    || now.duration_since(entry.last_failure) <= window
            });
        }
        let entry = accounts.entry(account).or_insert_with(|| AccountEntry {
            failures: 0,
            pending: 0,
            last_failure: now,
            next_slot: now,
            known: Vec::new(),
        });
        if client.is_some_and(|client| entry.known.contains(&client)) {
            return Ok(false);
        }
        if now.duration_since(entry.last_failure) > self.policy.account_window {
            entry.failures = 0;
        }
        if entry.failures + entry.pending >= self.policy.account_failures {
            if entry.next_slot > now {
                return Err(entry.next_slot - now);
            }
            entry.next_slot = now + self.policy.account_interval;
        }
        entry.pending += 1;
        Ok(true)
    }

    fn record_failure_at(&self, lane: Lane, account: Option<u64>, now: Instant) {
        let mut entries = self.lock();
        prune(&mut entries, &self.policy, now);
        let entry = entries.entry(lane).or_insert_with(|| Entry::new(now));
        if entry.locked_for(now).is_some() {
            return;
        }
        entry.restart_if_over(&self.policy, now);
        entry.failures = entry.failures.saturating_add(1);
        if let Some(account) = account {
            match entry.by_account.iter_mut().find(|(a, _)| *a == account) {
                Some((_, failures)) => *failures += 1,
                None => entry.by_account.push((account, 1)),
            }
        }
        if entry.failures >= self.policy.max_failures {
            entry.locked_until = Some(now + self.policy.lockout);
            entry.failures = 0;
            entry.by_account.clear();
            entry.window_start = now;
        }
    }
}

/// A sign-in being checked, reserved with [`AuthThrottle::begin`]. Dropped
/// without an outcome (the server failed, or the client went away and
/// learned nothing) it counts as neither.
#[derive(Debug)]
#[must_use = "report the outcome with succeed or fail"]
pub struct Attempt<'a> {
    throttle: &'a AuthThrottle,
    lane: Option<Lane>,
    account: u64,
    counts_for_account: bool,
}

impl Attempt<'_> {
    fn client(&self) -> Option<IpAddr> {
        self.lane.map(|(client, _)| client)
    }

    /// Apply the limit on guesses at one account; call it before checking a
    /// password someone may have chosen. `known_device` is for a client that
    /// proved it signed in to the account before.
    pub fn admit_to_account(&mut self, known_device: bool) -> Result<(), Duration> {
        if !known_device && !self.counts_for_account {
            self.counts_for_account =
                self.throttle
                    .admit_to_account_at(self.account, self.client(), Instant::now())?;
        }
        Ok(())
    }

    /// Signed in: the client's failures for this account are forgotten, not
    /// those for others.
    pub fn succeed(self) {
        let Some(lane) = self.lane else { return };
        let (client, _) = lane;
        if let Some(entry) = self.throttle.lock().get_mut(&lane)
            && let Some(at) = entry
                .by_account
                .iter()
                .position(|(a, _)| *a == self.account)
        {
            let (_, failures) = entry.by_account.swap_remove(at);
            entry.failures = entry.failures.saturating_sub(failures);
        }
        let now = Instant::now();
        let mut accounts = self.throttle.lock_accounts();
        let entry = accounts
            .entry(self.account)
            .or_insert_with(|| AccountEntry {
                failures: 0,
                pending: 0,
                last_failure: now,
                next_slot: now,
                known: Vec::new(),
            });
        entry.known.retain(|known| *known != client);
        if entry.known.len() >= MAX_KNOWN_CLIENTS {
            entry.known.remove(0);
        }
        entry.known.push(client);
    }

    /// The credentials were wrong.
    pub fn fail(self) {
        let now = Instant::now();
        if let Some(lane) = self.lane {
            self.throttle
                .record_failure_at(lane, Some(self.account), now);
        }
        if self.counts_for_account
            && let Some(entry) = self.throttle.lock_accounts().get_mut(&self.account)
        {
            entry.failures = entry.failures.saturating_add(1);
            entry.last_failure = now;
        }
    }
}

impl Drop for Attempt<'_> {
    /// Runs after `succeed` and `fail` too: the reservation ends once the
    /// outcome is recorded, so there is no gap between them.
    fn drop(&mut self) {
        if let Some(lane) = self.lane
            && let Some(entry) = self.throttle.lock().get_mut(&lane)
        {
            entry.pending = entry.pending.saturating_sub(1);
        }
        if self.counts_for_account
            && let Some(entry) = self.throttle.lock_accounts().get_mut(&self.account)
        {
            entry.pending = entry.pending.saturating_sub(1);
        }
        self.throttle.settled.notify_waiters();
    }
}

fn prune(entries: &mut HashMap<Lane, Entry>, policy: &ThrottlePolicy, now: Instant) {
    if entries.len() >= PRUNE_THRESHOLD {
        entries.retain(|_, entry| {
            entry.pending > 0
                || entry.locked_for(now).is_some()
                || now.duration_since(entry.window_start) <= policy.window
        });
    }
}

/// What a client is counted by: its address, or for IPv6 its /64.
pub(crate) fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let mut segments = v6.segments();
            segments[4..].fill(0);
            IpAddr::V6(segments.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ThrottlePolicy {
        ThrottlePolicy {
            max_failures: 3,
            window: Duration::from_secs(60),
            lockout: Duration::from_secs(300),
            account_failures: 4,
            ..ThrottlePolicy::default()
        }
    }

    #[test]
    fn locks_after_failures_inside_window() {
        let throttle = AuthThrottle::new(policy());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..3 {
            assert!(throttle.blocked_for_at(ip, now).is_none());
            throttle.record_failure_at((client_key(ip), None), None, now);
        }
        assert!(throttle.blocked_for_at(ip, now).is_some());
        assert!(
            throttle
                .blocked_for_at(ip, now + Duration::from_secs(301))
                .is_none()
        );
    }

    #[test]
    fn failures_outside_window_do_not_accumulate() {
        let throttle = AuthThrottle::new(policy());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let start = Instant::now();
        for step in 0..10u64 {
            throttle.record_failure_at(
                (client_key(ip), None),
                None,
                start + Duration::from_secs(step * 61),
            );
        }
        assert!(
            throttle
                .blocked_for_at(ip, start + Duration::from_secs(10 * 61))
                .is_none()
        );
    }

    #[test]
    fn ipv6_clients_share_their_64_prefix() {
        let throttle = AuthThrottle::new(policy());
        let now = Instant::now();
        for host in 1..=3 {
            let ip: IpAddr = format!("2001:db8:1:2::{host}").parse().unwrap();
            throttle.record_failure_at((client_key(ip), None), None, now);
        }
        let sibling: IpAddr = "2001:db8:1:2:ffff::1".parse().unwrap();
        assert!(throttle.blocked_for_at(sibling, now).is_some());
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(throttle.blocked_for_at(other, now).is_none());
    }

    #[test]
    fn idle_entries_are_pruned() {
        let throttle = AuthThrottle::new(policy());
        let start = Instant::now();
        for i in 0..PRUNE_THRESHOLD as u32 {
            throttle.record_failure_at((IpAddr::V4(i.into()), None), None, start);
        }
        assert_eq!(throttle.tracked_clients(), PRUNE_THRESHOLD);
        throttle.record_failure_at(
            ("198.51.100.1".parse().unwrap(), None),
            None,
            start + Duration::from_secs(120),
        );
        assert_eq!(throttle.tracked_clients(), 1);
    }

    #[test]
    fn reset_clears_client() {
        let throttle = AuthThrottle::new(policy());
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        for _ in 0..3 {
            throttle.record_failure(ip);
        }
        throttle.reset(ip);
        assert!(throttle.blocked_for(ip).is_none());
    }

    #[test]
    fn reset_does_not_forgive_without_end() {
        let throttle = AuthThrottle::new(policy());
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        for _ in 0..100 {
            for _ in 0..2 {
                throttle.record_failure(ip);
            }
            throttle.reset(ip);
        }
        assert!(throttle.blocked_for(ip).is_some());
    }

    #[tokio::test]
    async fn guesses_sent_together_all_count() {
        let throttle = std::sync::Arc::new(AuthThrottle::new(policy()));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let checked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guesses: Vec<_> = (0..50)
            .map(|_| {
                let (throttle, checked) = (throttle.clone(), checked.clone());
                tokio::spawn(async move {
                    if let Ok(attempt) = throttle.begin(Some(ip), "me@example.test").await {
                        checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        attempt.fail();
                    }
                })
            })
            .collect();
        for guess in guesses {
            guess.await.unwrap();
        }
        assert_eq!(checked.load(std::sync::atomic::Ordering::SeqCst), 3);

        // Right passwords sent together all pass.
        let ip: IpAddr = "192.0.2.2".parse().unwrap();
        let logins: Vec<_> = (0..20)
            .map(|_| {
                let throttle = throttle.clone();
                tokio::spawn(async move {
                    let attempt = throttle.begin(Some(ip), "me@example.test").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    attempt.succeed();
                })
            })
            .collect();
        for login in logins {
            login.await.unwrap();
        }
    }

    #[tokio::test]
    async fn signing_in_clears_only_that_accounts_failures() {
        let throttle = AuthThrottle::new(policy());
        let ip = Some("192.0.2.1".parse().unwrap());
        for _ in 0..2 {
            throttle
                .begin(ip, "victim@example.test")
                .await
                .unwrap()
                .fail();
            throttle
                .begin(ip, "own@example.test")
                .await
                .unwrap()
                .succeed();
        }
        throttle
            .begin(ip, "victim@example.test")
            .await
            .unwrap()
            .fail();
        assert!(throttle.begin(ip, "victim@example.test").await.is_err());
        assert!(throttle.begin(ip, "third@example.test").await.is_err());

        let ip = Some("192.0.2.2".parse().unwrap());
        for _ in 0..10 {
            throttle
                .begin(ip, "typo@example.test")
                .await
                .unwrap()
                .fail();
            throttle
                .begin(ip, "Typo@example.test")
                .await
                .unwrap()
                .succeed();
        }
    }

    #[tokio::test]
    async fn one_accounts_failures_do_not_lock_out_others_behind_the_address() {
        let throttle = AuthThrottle::new(policy());
        let office = Some("192.0.2.1".parse().unwrap());
        let (ann, bo) = ("ann@example.test", "bo@example.test");
        for account in [ann, bo] {
            throttle.begin(office, account).await.unwrap().succeed();
        }
        for _ in 0..3 {
            throttle.begin(office, ann).await.unwrap().fail();
        }
        assert!(throttle.begin(office, ann).await.is_err());
        throttle.begin(office, bo).await.unwrap().succeed();
        // Guesses at accounts that never signed in there are still counted
        // together, and do not lock out those that did.
        for guess in 0..3 {
            let account = format!("guess{guess}@example.test");
            throttle.begin(office, &account).await.unwrap().fail();
        }
        assert!(throttle.begin(office, "cy@example.test").await.is_err());
        throttle.begin(office, bo).await.unwrap().succeed();
        // Bo's own allowance is no larger for it.
        for _ in 0..3 {
            throttle.begin(office, bo).await.unwrap().fail();
        }
        assert!(throttle.begin(office, bo).await.is_err());
    }

    #[tokio::test]
    async fn guesses_at_one_account_are_slowed_but_its_owner_is_not() {
        let throttle = AuthThrottle::new(policy());
        let account = "me@example.test";
        let home = Some("198.51.100.1".parse().unwrap());
        let mut attempt = throttle.begin(home, account).await.unwrap();
        attempt.admit_to_account(false).unwrap();
        attempt.succeed();

        let mut let_through = 0;
        for host in 1..=100u8 {
            let ip = Some(IpAddr::V4([192, 0, 2, host].into()));
            let mut attempt = throttle.begin(ip, account).await.unwrap();
            if attempt.admit_to_account(false).is_ok() {
                let_through += 1;
                attempt.fail();
            }
        }
        // The allowance, and one for the first interval.
        assert_eq!(let_through, 5);

        // The owner's address and devices, and other accounts, are free.
        let mut attempt = throttle.begin(home, account).await.unwrap();
        attempt.admit_to_account(false).unwrap();
        let elsewhere = Some("203.0.113.1".parse().unwrap());
        let mut attempt = throttle.begin(elsewhere, account).await.unwrap();
        let wait = attempt.admit_to_account(false).unwrap_err();
        assert!(wait <= ThrottlePolicy::default().account_interval);
        attempt.admit_to_account(true).unwrap();
        let mut attempt = throttle.begin(elsewhere, "you@example.test").await.unwrap();
        attempt.admit_to_account(false).unwrap();
    }
}
