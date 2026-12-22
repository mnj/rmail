//! A bound on the memory that messages being received may hold.
//!
//! A message is kept in memory from its first byte until it is delivered,
//! and a client may stop sending halfway. Without a bound every one of the
//! allowed sessions could hold a message of the largest size. So each
//! message gets a small allowance, which ordinary mail fits in, and beyond
//! that takes from a budget all sessions share. When the budget is used up,
//! large messages are put off with a temporary error, and small ones still
//! come in.

use std::sync::{Arc, OnceLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Memory every message may use without asking.
pub(crate) const ALLOWANCE: usize = 256 * 1024;
/// The budget is counted in blocks of this size.
const BLOCK: usize = 64 * 1024;
const MIN_BUDGET: usize = 256 * 1024 * 1024;

static SHARED: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Room for at least four messages of the largest size.
fn budget_for(max_message_bytes: usize) -> usize {
    MIN_BUDGET.max(max_message_bytes.saturating_mul(4))
}

/// Size the shared budget. Called once at startup.
pub(crate) fn set_limit(max_message_bytes: usize) {
    let _ = SHARED.set(budget(budget_for(max_message_bytes)));
}

fn budget(bytes: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new((bytes / BLOCK).min(Semaphore::MAX_PERMITS)))
}

/// The memory one message holds; given back when dropped.
pub(crate) struct Reservation {
    budget: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Default for Reservation {
    fn default() -> Self {
        Self {
            budget: SHARED
                .get_or_init(|| {
                    budget(budget_for(
                        rmail_common::message_size::DEFAULT_MAX_MESSAGE_BYTES,
                    ))
                })
                .clone(),
            permit: None,
        }
    }
}

impl Reservation {
    /// From a budget of its own.
    #[cfg(test)]
    pub(crate) fn of(bytes: usize) -> Self {
        Self {
            budget: budget(bytes),
            permit: None,
        }
    }

    /// Append `bytes` to `data`, taking what the buffer grows by from the
    /// budget. False, with `data` unchanged, when the budget is used up;
    /// waiting for it could make sessions wait for each other forever.
    pub(crate) fn extend(&mut self, data: &mut Vec<u8>, bytes: &[u8]) -> bool {
        let needed = data.len() + bytes.len();
        if needed > data.capacity() {
            // Not doubled like `Vec` does: that could hold twice the size.
            let capacity = needed.max(data.capacity() + data.capacity() / 4);
            if !self.cover(capacity) {
                return false;
            }
            data.reserve_exact(capacity - data.len());
        }
        data.extend_from_slice(bytes);
        true
    }

    /// Give everything back: the buffer is gone.
    pub(crate) fn release(&mut self) {
        self.permit = None;
    }

    fn cover(&mut self, bytes: usize) -> bool {
        let blocks = bytes.saturating_sub(ALLOWANCE).div_ceil(BLOCK);
        let held = self
            .permit
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        if blocks <= held {
            return true;
        }
        let Ok(more) = u32::try_from(blocks - held) else {
            return false;
        };
        match self.budget.clone().try_acquire_many_owned(more) {
            Ok(more) => {
                match &mut self.permit {
                    Some(permit) => permit.merge(more),
                    None => self.permit = Some(more),
                }
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_messages_share_a_budget_and_small_ones_need_none() {
        let mut first = Reservation::of(1024 * 1024);
        let mut second = Reservation {
            budget: first.budget.clone(),
            permit: None,
        };
        let (mut one, mut two) = (Vec::new(), Vec::new());
        assert!(first.extend(&mut one, &vec![0; 1024 * 1024]));
        // What is left does not cover a second one, but the allowance is
        // always there.
        assert!(second.extend(&mut two, &[1; ALLOWANCE]));
        assert!(!second.extend(&mut two, &vec![0; 512 * 1024]));
        assert_eq!(two.len(), ALLOWANCE);
        drop(first);
        assert!(second.extend(&mut two, &vec![0; 512 * 1024]));
        drop(second);
    }

    #[test]
    fn growing_by_small_steps_stays_within_the_budget() {
        let mut reservation = Reservation::of(2 * 1024 * 1024);
        let mut data = Vec::new();
        let step = [0; 4096];
        while reservation.extend(&mut data, &step) {}
        assert!(data.capacity() <= ALLOWANCE + 2 * 1024 * 1024);
        assert!(data.len() >= 1024 * 1024);
    }

    #[test]
    fn the_budget_follows_the_message_size() {
        assert_eq!(budget_for(35 * 1024 * 1024), 256 * 1024 * 1024);
        assert_eq!(budget_for(100 * 1024 * 1024), 400 * 1024 * 1024);
    }
}
