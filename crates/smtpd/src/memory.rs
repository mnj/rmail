//! A bound on the memory that messages being received may hold.
//!
//! A message is kept in memory from its first byte until it is delivered,
//! and a client may stop sending halfway. Without a bound every one of the
//! allowed sessions could hold a message of the largest size. So each
//! message gets a small allowance, which ordinary mail fits in, and beyond
//! that takes from a budget all sessions share. When the budget is used up,
//! large messages are put off with a temporary error, and small ones still
//! come in.
//!
//! Strangers must not be able to use it all up: a client gets a quarter of
//! the budget at most, and the last quarter is for signed-in users. The
//! site's own relay delivers everybody's mail over a few connections, so it
//! neither shares the budget nor is limited like one client: LMTP has a
//! second budget of the same size, which costs nothing where it is not used.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Memory every message may use without asking.
pub(crate) const ALLOWANCE: usize = 256 * 1024;
const MIN_BUDGET: usize = 256 * 1024 * 1024;
/// What a message of the largest size may need on top of it: the buffer
/// grows by whole reads.
const SLACK: usize = 1024 * 1024;

static BUDGETS: OnceLock<Budgets> = OnceLock::new();

/// Who a message is received from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Client {
    /// Another server, by address (IPv6 by /64, which one host can fill).
    Peer(IpAddr),
    /// A signed-in user, from wherever they connect.
    User(String),
    /// This site's own relay (LMTP).
    Site,
}

impl Client {
    pub(crate) fn peer(address: Option<IpAddr>) -> Self {
        match address {
            Some(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
                Some(ip) => Self::Peer(ip.into()),
                None => {
                    let network = u128::from(ip) & !u128::from(u64::MAX);
                    Self::Peer(Ipv6Addr::from(network).into())
                }
            },
            Some(ip) => Self::Peer(ip),
            None => Self::Peer(Ipv6Addr::UNSPECIFIED.into()),
        }
    }
}

struct Budgets {
    shared: Arc<Budget>,
    /// For [`Client::Site`].
    relay: Arc<Budget>,
}

impl Budgets {
    fn new(max_message_bytes: usize) -> Self {
        let bytes = budget_for(max_message_bytes);
        Self {
            shared: Budget::new(bytes),
            relay: Budget::new(bytes),
        }
    }

    fn reserve(&self, client: Client) -> Reservation {
        let budget = match client {
            Client::Site => &self.relay,
            Client::User(_) | Client::Peer(_) => &self.shared,
        };
        Reservation::from(budget, client)
    }
}

struct Budget {
    total: usize,
    used: Mutex<Used>,
}

#[derive(Default)]
struct Used {
    total: usize,
    clients: HashMap<Client, usize>,
}

impl Budget {
    fn new(total: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            used: Mutex::default(),
        })
    }

    fn take(&self, client: &Client, bytes: usize) -> bool {
        let share = self.total / 4;
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let limit = match client {
            Client::User(_) | Client::Site => self.total,
            Client::Peer(_) => self.total - share,
        };
        let held = used.clients.get(client).copied().unwrap_or(0) + bytes;
        if used.total + bytes > limit || (*client != Client::Site && held > share) {
            return false;
        }
        used.total += bytes;
        used.clients.insert(client.clone(), held);
        true
    }

    fn give_back(&self, client: &Client, bytes: usize) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.total -= bytes;
        if let Some(held) = used.clients.get_mut(client) {
            *held -= bytes;
            if *held == 0 {
                used.clients.remove(client);
            }
        }
    }
}

/// Room for at least four messages of the largest size, so that one fits in
/// a client's share.
fn budget_for(max_message_bytes: usize) -> usize {
    MIN_BUDGET.max(max_message_bytes.saturating_add(SLACK).saturating_mul(4))
}

/// Size the budgets. Called once at startup.
pub(crate) fn set_limit(max_message_bytes: usize) {
    let _ = BUDGETS.set(Budgets::new(max_message_bytes));
}

/// The memory one message holds; given back when dropped.
pub(crate) struct Reservation {
    budget: Arc<Budget>,
    client: Client,
    /// Bytes taken from the budget.
    held: usize,
}

impl Reservation {
    pub(crate) fn new(client: Client) -> Self {
        BUDGETS
            .get_or_init(|| Budgets::new(rmail_common::message_size::DEFAULT_MAX_MESSAGE_BYTES))
            .reserve(client)
    }

    fn from(budget: &Arc<Budget>, client: Client) -> Self {
        Self {
            budget: budget.clone(),
            client,
            held: 0,
        }
    }

    /// From a budget of its own.
    #[cfg(test)]
    pub(crate) fn of(bytes: usize) -> Self {
        Self::from(&Budget::new(bytes), Client::User(String::new()))
    }

    /// Append `bytes` to `data`, taking what the buffer grows by from the
    /// budget. False, with `data` unchanged, when the budget is used up;
    /// waiting for it could make sessions wait for each other forever.
    pub(crate) fn extend(&mut self, data: &mut Vec<u8>, bytes: &[u8]) -> bool {
        let needed = data.len() + bytes.len();
        if needed > data.capacity() {
            // Not doubled like `Vec` does: that could hold twice the size.
            let roomy = needed.max(data.capacity() + data.capacity() / 4);
            let Some(capacity) = [roomy, needed]
                .into_iter()
                .find(|capacity| self.cover(*capacity))
            else {
                return false;
            };
            data.reserve_exact(capacity - data.len());
        }
        data.extend_from_slice(bytes);
        true
    }

    /// Give everything back: the buffer is gone.
    pub(crate) fn release(&mut self) {
        if self.held > 0 {
            self.budget.give_back(&self.client, self.held);
            self.held = 0;
        }
    }

    fn cover(&mut self, bytes: usize) -> bool {
        let more = bytes.saturating_sub(ALLOWANCE).saturating_sub(self.held);
        if more > 0 && !self.budget.take(&self.client, more) {
            return false;
        }
        self.held += more;
        true
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn peer(n: u8) -> Client {
        Client::peer(Some([192, 0, 2, n].into()))
    }

    fn user() -> Client {
        Client::User("user@example.test".into())
    }

    #[test]
    fn large_messages_share_a_budget_and_small_ones_need_none() {
        let budget = Budget::new(4 * MIB);
        let mut first = Reservation::from(&budget, Client::Site);
        let mut second = Reservation::from(&budget, Client::Site);
        let (mut one, mut two) = (Vec::new(), Vec::new());
        assert!(first.extend(&mut one, &vec![0; 3 * MIB]));
        // What is left does not cover a second one, but the allowance is
        // always there.
        assert!(second.extend(&mut two, &[1; ALLOWANCE]));
        assert!(!second.extend(&mut two, &vec![0; 2 * MIB]));
        assert_eq!(two.len(), ALLOWANCE);
        drop(first);
        assert!(second.extend(&mut two, &vec![0; 2 * MIB]));
        drop(second);
        let used = budget.used.lock().unwrap();
        assert!(used.total == 0 && used.clients.is_empty());
    }

    /// Sessions that never finish their messages, from as many addresses as
    /// you like, leave room for a signed-in user.
    #[test]
    fn strangers_cannot_use_up_the_budget() {
        let budget = Budget::new(64 * MIB);
        let hold = |client: Client| {
            let mut reservation = Reservation::from(&budget, client);
            let mut data = Vec::new();
            let step = [0; 64 * 1024];
            while data.len() < 5 * MIB && reservation.extend(&mut data, &step) {}
            (reservation, data)
        };
        // One client gets its share.
        let one: Vec<_> = (0..20).map(|_| hold(peer(1))).collect();
        let used = budget.used.lock().unwrap().total;
        assert!((15 * MIB..=16 * MIB).contains(&used), "{used}");
        let others: Vec<_> = (0..200).map(|n| hold(peer(2 + n))).collect();
        assert!(budget.used.lock().unwrap().total <= 48 * MIB);
        let mut stranger = Reservation::from(&budget, peer(250));
        assert!(!stranger.extend(&mut Vec::new(), &vec![0; 4 * MIB]));

        let mut submission = Reservation::from(&budget, user());
        assert!(submission.extend(&mut Vec::new(), &vec![0; 15 * MIB]));
        // Nor does one user keep the others out.
        assert!(!Reservation::from(&budget, user()).extend(&mut Vec::new(), &vec![0; 2 * MIB]));
        drop((one, others));
        assert!(stranger.extend(&mut Vec::new(), &vec![0; 4 * MIB]));
    }

    /// However much strangers hold, the site's own relay can deliver large
    /// messages side by side, more than one other client could.
    #[test]
    fn the_relay_has_a_budget_of_its_own() {
        let budgets = Budgets::new(35 * MIB);
        let hold = |client: Client| {
            let mut reservation = budgets.reserve(client);
            reservation.cover(35 * MIB).then_some(reservation)
        };
        let strangers: Vec<_> = (0..100).filter_map(|n| hold(peer(n))).collect();
        assert!(hold(peer(200)).is_none());
        let relayed: Vec<_> = (0..20).filter_map(|_| hold(Client::Site)).collect();
        assert_eq!((strangers.len(), relayed.len()), (5, 7));
        // Nor does the relay take anything from them.
        drop(strangers);
        assert!(hold(peer(200)).is_some());
    }

    #[test]
    fn an_ipv6_network_is_one_client() {
        let client = |ip: &str| Client::peer(Some(ip.parse().unwrap()));
        assert_eq!(client("2001:db8:1:2::1"), client("2001:db8:1:2:ffff::9"));
        assert_ne!(client("2001:db8:1:2::1"), client("2001:db8:1:3::1"));
        assert_eq!(client("::ffff:192.0.2.1"), peer(1));
    }

    #[test]
    fn growing_by_small_steps_stays_within_the_budget() {
        let mut reservation = Reservation::of(8 * MIB);
        let mut data = Vec::new();
        let step = [0; 4096];
        while reservation.extend(&mut data, &step) {}
        assert!(data.capacity() <= ALLOWANCE + 2 * MIB);
        assert!(data.len() > 2 * MIB);
    }

    #[test]
    fn the_budget_follows_the_message_size() {
        assert_eq!(budget_for(35 * MIB), 256 * MIB);
        // The largest message fits in one client's share.
        assert_eq!(budget_for(100 * MIB) / 4, 101 * MIB);
    }
}
