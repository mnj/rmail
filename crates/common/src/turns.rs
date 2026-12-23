//! Turns for work that one account must not take all the room for.
//!
//! Work on an account's mail often excludes other work on it anyway, such as
//! writing to its database. What waits for that must not hold what the
//! accounts share: threads, connections, permits. So it waits here first.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// At most `at_once` turns for each account.
pub struct Turns {
    at_once: usize,
    /// The accounts that have a turn or wait for one.
    accounts: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Turns {
    pub fn new(at_once: usize) -> Self {
        Self {
            at_once,
            accounts: Mutex::default(),
        }
    }

    /// The account's next turn, in the order asked for. `None` when it does
    /// not come within `patience`, or `max_waiting` wait already.
    pub async fn take(
        &'static self,
        account: &str,
        patience: Duration,
        max_waiting: usize,
    ) -> Option<Turn> {
        let (mut turn, turns) = {
            let mut accounts = self.lock();
            let turns = accounts
                .entry(account.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.at_once)));
            // Everyone who has a turn or waits for one holds a reference, and
            // so does the map.
            let others = Arc::strong_count(turns) - 1;
            if others >= self.at_once.saturating_add(max_waiting) {
                return None;
            }
            let turn = Turn {
                turns: self,
                account: account.to_string(),
                permit: None,
            };
            (turn, turns.clone())
        };
        turn.permit = tokio::time::timeout(patience, turns.acquire_owned())
            .await
            .ok()?
            .ok();
        turn.permit.is_some().then_some(turn)
    }

    /// How many have a turn for the account or wait for one.
    pub fn queue(&self, account: &str) -> usize {
        self.lock()
            .get(account)
            .map_or(0, |turns| Arc::strong_count(turns) - 1)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<Semaphore>>> {
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One of an account's turns, or the wait for it. The next one's comes when
/// it is dropped.
pub struct Turn {
    turns: &'static Turns,
    account: String,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut accounts = self.turns.lock();
        self.permit = None;
        // Only the map holds it, so nobody has a turn or waits. New ones are
        // handed out under the same lock.
        if accounts
            .get(&self.account)
            .is_some_and(|turns| Arc::strong_count(turns) == 1)
        {
            accounts.remove(&self.account);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    const LONG: Duration = Duration::from_secs(3600);

    #[tokio::test(start_paused = true)]
    async fn an_account_waits_only_for_itself() {
        static TURNS: LazyLock<Turns> = LazyLock::new(|| Turns::new(2));
        let first = TURNS.take("a", LONG, 9).await.unwrap();
        let second = TURNS.take("a", LONG, 9).await.unwrap();
        assert!(TURNS.take("a", LONG, 9).await.is_none());
        assert!(TURNS.take("b", Duration::ZERO, 0).await.is_some());

        // In order, and whoever gave up is not waited for.
        let waits = |n: u64| {
            tokio::spawn(async move {
                let turn = TURNS.take("a", Duration::from_secs(n), 9).await;
                turn.map(|_| tokio::time::Instant::now())
            })
        };
        let (gives_up, third, fourth) = (waits(1), waits(100), waits(100));
        assert!(gives_up.await.unwrap().is_none());
        drop(first);
        assert!(third.await.unwrap().unwrap() <= fourth.await.unwrap().unwrap());
        drop(second);
        assert!(TURNS.lock().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn only_so_many_wait() {
        static TURNS: LazyLock<Turns> = LazyLock::new(|| Turns::new(1));
        let turn = TURNS.take("a", LONG, 0).await.unwrap();
        let waiting: Vec<_> = (0..3)
            .map(|_| tokio::spawn(TURNS.take("a", LONG, 3)))
            .collect();
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        assert!(TURNS.take("a", LONG, 3).await.is_none());
        assert_eq!(started.elapsed(), Duration::ZERO);
        drop(turn);
        for waited in waiting {
            assert!(waited.await.unwrap().is_some());
        }
        assert!(TURNS.lock().is_empty());
    }
}
