//! Keeps refused mail from crowding out the history of mail that was taken.
//!
//! Anyone can connect and be refused, thousands of times a minute, and each
//! time leaves a dozen events. So the writer looks at what an address had
//! refused lately: the first refusals of an hour are kept one by one, the
//! others are only counted. An event that may still belong to a message that
//! will be taken is held back until that is known, and written then.
//!
//! What was kept of refused mail is reported as [`Part`]s, for which
//! [`super::retention`] has a limit of its own.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

use super::TrackingEvent;
use crate::message_trace::Outcome;

/// Refusals of one address that are kept one by one in each [`SPAN_MS`].
const SINGLE_REFUSALS: u32 = 50;
/// Events of one address that are written in each [`SPAN_MS`] without a
/// message being taken: a client can also be busy without being refused.
const UNTAKEN_EVENTS: u32 = 1_000;
const SPAN_MS: i64 = 60 * 60 * 1_000;
/// Commands and replies held back for one connection.
const HELD_EVENTS: usize = 64;
/// Addresses looked at each for itself. Those beyond share one entry.
const MAX_SOURCES: usize = 10_000;
const MAX_CONNECTIONS: usize = 10_000;
/// After this time without an event, the end of a connection was missed.
const LOST_MS: i64 = 60 * 60 * 1_000;
/// Messages of one connection whose later events are recognized.
const RECENT: usize = 8;

/// What to write in one transaction.
#[derive(Default)]
pub(super) struct Batch {
    pub(super) events: Vec<TrackingEvent>,
    /// Written, in this batch or before, and no message was taken.
    pub(super) untaken: Vec<Part>,
    /// Not written, by address and time span.
    pub(super) counted: BTreeMap<(String, i64), Counted>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Part {
    /// The events with this tracking id.
    Message(String),
    /// Those of this connection that belong to no message.
    Connection(String),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Counted {
    pub(super) attempts: u32,
    pub(super) last_ms: i64,
}

#[derive(Default)]
pub(super) struct Gate {
    span: i64,
    sources: HashMap<String, Source>,
    connections: HashMap<String, Connection>,
}

/// What an address did in the current time span.
#[derive(Default)]
struct Source {
    refusals: u32,
    events: u32,
}

impl Source {
    fn floods(&self) -> bool {
        self.refusals >= SINGLE_REFUSALS || self.events >= UNTAKEN_EVENTS
    }
}

#[derive(Default)]
struct Connection {
    source: String,
    last_ms: i64,
    current: Option<Message>,
    /// Ids of messages that were taken, latest last.
    taken: VecDeque<String>,
    /// There was a message, whatever became of it.
    any_message: bool,
    /// Events without a message were written.
    written: bool,
    held: Vec<TrackingEvent>,
}

struct Message {
    id: String,
    /// Events written before it is known whether it will be taken.
    written: u32,
    /// Refusals that were written or counted.
    refusals: u32,
}

/// Whether this makes the message one that was taken.
fn takes(event: &TrackingEvent) -> bool {
    event
        .facts
        .as_ref()
        .and_then(|facts| facts.outcome)
        .is_some_and(Outcome::is_taken)
}

fn is_refusal(event: &TrackingEvent) -> bool {
    matches!(
        event.phase.as_str(),
        "sender_refused" | "recipient_refused" | "content_refused"
    )
}

fn is_end(event: &TrackingEvent) -> bool {
    event.kind == "connection" && event.phase == "disconnected"
}

/// Commands, replies and refusals can be left out of the history of a message
/// that is taken after all; who sent it to whom cannot.
fn is_essential(event: &TrackingEvent) -> bool {
    event.kind == "message" && !is_refusal(event)
}

/// What counts as one address. A customer usually has a whole IPv6 /64.
fn source(peer: &str) -> String {
    let Ok(address) = peer.parse::<SocketAddr>() else {
        return peer.to_string();
    };
    match address.ip().to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => {
            let network = u128::from(address) & !u128::from(u64::MAX);
            format!("{}/64", std::net::Ipv6Addr::from(network))
        }
    }
}

impl Batch {
    fn count(&mut self, source: &str, span: i64, attempts: u32, at_ms: i64) {
        if attempts == 0 {
            return;
        }
        let counted = self.counted.entry((source.to_string(), span)).or_default();
        counted.attempts = counted.attempts.saturating_add(attempts);
        counted.last_ms = counted.last_ms.max(at_ms);
    }
}

impl Gate {
    /// Decide about one event.
    pub(super) fn add(&mut self, event: TrackingEvent, batch: &mut Batch) {
        let peer = match &event.peer_addr {
            Some(peer) if event.service == "smtpd" && event.direction == "inbound" => peer,
            _ => return batch.events.push(event),
        };
        let now = event.timestamp_ms;
        let span = now - now.rem_euclid(SPAN_MS);
        // Threads can report a little out of order, but a clock can also be
        // set back.
        if span > self.span || self.span - span > SPAN_MS {
            self.span = span;
            self.sources.clear();
        }
        if !self.connections.contains_key(&event.connection_id) {
            if self.connections.len() >= MAX_CONNECTIONS {
                self.connections
                    .retain(|_, connection| now - connection.last_ms < LOST_MS);
            }
            if self.connections.len() >= MAX_CONNECTIONS {
                return batch.events.push(event);
            }
            let connection = Connection {
                source: source(peer),
                ..Default::default()
            };
            self.connections
                .insert(event.connection_id.clone(), connection);
        }
        let Some(connection) = self.connections.get_mut(&event.connection_id) else {
            return batch.events.push(event);
        };
        connection.last_ms = now;
        let name =
            if self.sources.contains_key(&connection.source) || self.sources.len() < MAX_SOURCES {
                connection.source.clone()
            } else {
                String::new()
            };
        let source = self.sources.entry(name.clone()).or_default();
        let mut step = Step {
            name: &name,
            span: self.span,
            source,
            batch,
        };
        let ends = is_end(&event);
        let id = event.connection_id.clone();
        connection.add(event, &mut step);
        if ends {
            connection.end(&id, now, &mut step);
            self.connections.remove(&id);
        }
    }
}

/// Where the events of a connection go.
struct Step<'a> {
    name: &'a str,
    span: i64,
    source: &'a mut Source,
    batch: &'a mut Batch,
}

impl Connection {
    fn add(&mut self, event: TrackingEvent, step: &mut Step<'_>) {
        if let Some(id) = &event.message_id
            && self.taken.contains(id)
        {
            return step.batch.events.push(event);
        }
        if self.current.as_ref().map(|message| &message.id) != event.message_id.as_ref() {
            self.end_message(event.timestamp_ms, step);
            self.current = event.message_id.clone().map(|id| Message {
                id,
                written: 0,
                refusals: 0,
            });
        }
        if let Some(message) = self.current.take_if(|_| takes(&event)) {
            self.any_message = true;
            // They were not wasted on refused mail.
            step.source.events = step.source.events.saturating_sub(message.written);
            step.batch.events.append(&mut self.held);
            step.batch.events.push(event);
            if self.taken.len() == RECENT {
                self.taken.pop_front();
            }
            self.taken.push_back(message.id);
            return;
        }
        // What was begun gets its end.
        let ends = is_end(&event) && self.written;
        if step.source.floods() && !ends {
            return self.hold(event, step);
        }
        step.source.events += 1;
        if is_refusal(&event) {
            step.source.refusals += 1;
        }
        match &mut self.current {
            Some(message) => {
                message.written += 1;
                message.refusals += u32::from(is_refusal(&event));
            }
            None => self.written = true,
        }
        step.batch.events.push(event);
    }

    fn hold(&mut self, event: TrackingEvent, step: &mut Step<'_>) {
        self.held.push(event);
        let spare = || self.held.iter().filter(|event| !is_essential(event));
        if spare().count() > HELD_EVENTS
            && let Some(first) = self.held.iter().position(|event| !is_essential(event))
        {
            let event = self.held.remove(first);
            self.leave_out(&event, step);
        }
    }

    /// Count a refusal that is not written.
    fn leave_out(&mut self, event: &TrackingEvent, step: &mut Step<'_>) {
        if !is_refusal(event) {
            return;
        }
        if let Some(message) = &mut self.current {
            message.refusals += 1;
        }
        step.batch
            .count(step.name, step.span, 1, event.timestamp_ms);
    }

    /// The message was not taken, or this would not be called.
    fn end_message(&mut self, now: i64, step: &mut Step<'_>) {
        let Some(id) = self.current.as_ref().map(|message| message.id.clone()) else {
            return;
        };
        self.any_message = true;
        let (gone, held) = std::mem::take(&mut self.held)
            .into_iter()
            .partition::<Vec<_>, _>(|event| event.message_id.as_ref() == Some(&id));
        self.held = held;
        for event in &gone {
            self.leave_out(event, step);
        }
        let Some(message) = self.current.take() else {
            return;
        };
        if message.written > 0 {
            step.batch.untaken.push(Part::Message(message.id));
            if message.refusals == 0 {
                // Never finished, which costs as much.
                step.source.refusals += 1;
            }
        } else if message.refusals == 0 {
            step.batch.count(step.name, step.span, 1, now);
        }
    }

    fn end(&mut self, id: &str, now: i64, step: &mut Step<'_>) {
        self.end_message(now, step);
        if !self.taken.is_empty() {
            step.batch.events.append(&mut self.held);
            return;
        }
        if self.written {
            step.batch.untaken.push(Part::Connection(id.to_string()));
            if !self.any_message {
                step.source.refusals += 1;
            }
        } else if !self.any_message {
            step.batch.count(step.name, step.span, 1, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_trace::Facts;

    const NOW: i64 = 1_790_000_000_000;

    struct Client {
        connection: String,
        peer: String,
        at_ms: i64,
    }

    impl Client {
        fn new(connection: &str, peer: &str) -> Self {
            Self {
                connection: connection.to_string(),
                peer: peer.to_string(),
                at_ms: NOW,
            }
        }

        fn event(&self, id: Option<&str>, kind: &str, phase: &str) -> TrackingEvent {
            let mut event = TrackingEvent::new("smtpd", &self.connection, "inbound", kind, phase);
            event.timestamp_ms = self.at_ms;
            event.peer_addr = Some(self.peer.clone());
            event.message_id = id.map(str::to_string);
            event
        }

        fn message(&self, id: &str, phase: &str, outcome: Outcome) -> TrackingEvent {
            let mut event = self.event(Some(id), "message", phase);
            event.facts = Some(Box::new(Facts::of("a@example.com", outcome)));
            event
        }

        /// A connection of its own that has one message refused.
        fn refused(&self, id: &str) -> Vec<TrackingEvent> {
            vec![
                self.event(None, "connection", "connected"),
                self.event(Some(id), "command", "mail"),
                self.event(Some(id), "command", "rcpt"),
                self.event(Some(id), "reply", "smtp_reply"),
                self.message(id, "recipient_refused", Outcome::Refused),
                self.event(None, "connection", "disconnected"),
            ]
        }
    }

    fn run(gate: &mut Gate, events: impl IntoIterator<Item = TrackingEvent>) -> Batch {
        let mut batch = Batch::default();
        for event in events {
            gate.add(event, &mut batch);
        }
        batch
    }

    fn attempts(batch: &Batch) -> u32 {
        batch.counted.values().map(|counted| counted.attempts).sum()
    }

    /// Use up what one address may have refused.
    fn flood(gate: &mut Gate, peer: &str) {
        for number in 0..SINGLE_REFUSALS {
            let client = Client::new(&format!("f{number}"), peer);
            let batch = run(gate, client.refused(&format!("r{number}")));
            assert_eq!((batch.events.len(), attempts(&batch)), (6, 0), "{number}");
            assert_eq!(
                batch.untaken,
                [
                    Part::Message(format!("r{number}")),
                    Part::Connection(format!("f{number}"))
                ]
            );
        }
    }

    #[test]
    fn after_the_first_refusals_an_address_is_only_counted() {
        let mut gate = Gate::default();
        flood(&mut gate, "192.0.2.1:25");
        let again = |gate: &mut Gate, peer: &str, at_ms| {
            let client = Client {
                at_ms,
                ..Client::new("more", peer)
            };
            run(gate, client.refused("more"))
        };
        let batch = again(&mut gate, "192.0.2.1:9999", NOW);
        assert!(batch.events.is_empty() && batch.untaken.is_empty());
        let ((address, from), counted) = batch.counted.first_key_value().unwrap();
        assert_eq!(address, "192.0.2.1");
        assert!(*from <= NOW && NOW - from < SPAN_MS);
        assert_eq!((counted.attempts, counted.last_ms), (1, NOW));
        // Others are not affected, nor is the next hour.
        assert_eq!(again(&mut gate, "192.0.2.2:25", NOW).events.len(), 6);
        let later = again(&mut gate, "192.0.2.1:25", NOW + SPAN_MS);
        assert_eq!(later.events.len(), 6);
        assert!(gate.connections.is_empty());
    }

    #[test]
    fn mail_from_a_flooding_address_keeps_its_history() {
        let mut gate = Gate::default();
        flood(&mut gate, "192.0.2.1:25");
        let client = Client::new("c", "192.0.2.1:25");
        let mut early = vec![client.event(None, "connection", "connected")];
        for _ in 0..HELD_EVENTS * 3 {
            early.push(client.event(Some("m"), "command", "rcpt"));
            early.push(client.message("m", "recipient_refused", Outcome::Refused));
        }
        early.insert(
            9,
            client.message("m", "recipient_accepted", Outcome::Unfinished),
        );
        let batch = run(&mut gate, early);
        assert!(batch.events.is_empty());
        assert!(attempts(&batch) > 0);
        let batch = run(
            &mut gate,
            [
                client.message("m", "stored", Outcome::Delivered),
                client.message("m", "accepted", Outcome::Forwarded),
                client.event(Some("m"), "reply", "smtp_reply"),
                client.event(None, "command", "quit"),
                client.event(None, "connection", "disconnected"),
            ],
        );
        let phases: Vec<_> = batch
            .events
            .iter()
            .map(|event| event.phase.as_str())
            .collect();
        assert_eq!(phases[0], "recipient_accepted");
        assert_eq!(batch.events.len(), 1 + HELD_EVENTS + 5);
        assert_eq!(phases[HELD_EVENTS + 1..][..2], ["stored", "accepted"]);
        assert!(batch.untaken.is_empty());
    }

    #[test]
    fn one_endless_connection_is_a_flood_too() {
        let mut gate = Gate::default();
        let client = Client::new("c", "[2001:db8:1:2:3::4]:25");
        // One envelope with thousands of unknown recipients.
        let mut events = vec![client.event(Some("m"), "command", "mail")];
        for _ in 0..7_000 {
            events.push(client.event(Some("m"), "command", "rcpt"));
            events.push(client.message("m", "recipient_refused", Outcome::Refused));
        }
        let batch = run(&mut gate, events);
        assert!(batch.events.len() <= 2 * SINGLE_REFUSALS as usize + 1);
        assert!(gate.connections["c"].held.len() <= HELD_EVENTS + 1);
        let mut counted = attempts(&batch);
        let batch = run(
            &mut gate,
            [client.event(None, "connection", "disconnected")],
        );
        counted += attempts(&batch);
        assert_eq!(counted, 7_000 - SINGLE_REFUSALS);
        assert_eq!(batch.untaken, [Part::Message("m".to_string())]);
        assert_eq!(batch.counted.keys().next().unwrap().0, "2001:db8:1:2::/64");

        // And one that asks for nothing.
        let client = Client::new("d", "192.0.2.7:25");
        let noop = || client.event(None, "command", "noop");
        let batch = run(&mut gate, std::iter::repeat_with(noop).take(5_000));
        assert_eq!(batch.events.len(), UNTAKEN_EVENTS as usize);
        assert!(gate.connections["d"].held.len() <= HELD_EVENTS + 1);
        // Or never sends the message it announces.
        let client = Client::new("e", "192.0.2.8:25");
        let batch = run(
            &mut gate,
            (0..500).map(|number| client.event(Some(&format!("e{number}")), "command", "mail")),
        );
        assert_eq!(batch.events.len(), SINGLE_REFUSALS as usize);
        assert_eq!(attempts(&batch), 500 - SINGLE_REFUSALS - 1);
    }

    #[test]
    fn a_busy_server_whose_mail_is_taken_is_no_flood() {
        let mut gate = Gate::default();
        let client = Client::new("c", "192.0.2.1:25");
        for number in 0..5_000 {
            let id = format!("m{number}");
            let mut events: Vec<_> = (0..10)
                .map(|_| client.event(Some(&id), "command", "data"))
                .collect();
            events.push(client.message(&id, "stored", Outcome::Delivered));
            let batch = run(&mut gate, events);
            assert_eq!(batch.events.len(), 11, "{number}");
            assert!(batch.untaken.is_empty() && batch.counted.is_empty());
        }
    }

    #[test]
    fn events_of_other_services_pass() {
        let mut gate = Gate::default();
        flood(&mut gate, "192.0.2.1:25");
        let client = Client::new("c", "192.0.2.1:25");
        let mut outbound = client.event(None, "connection", "connected");
        outbound.service = "outbound".to_string();
        let mut own = client.event(Some("m"), "command", "mail");
        own.peer_addr = None;
        assert_eq!(run(&mut gate, [outbound, own]).events.len(), 2);
    }

    #[test]
    fn many_addresses_and_lost_connections_take_a_bounded_amount_of_memory() {
        let mut gate = Gate::default();
        for number in 0..2 * MAX_SOURCES as u32 {
            let peer = format!("{}:25", std::net::Ipv4Addr::from(number));
            let client = Client::new(&format!("c{number}"), &peer);
            run(&mut gate, [client.event(None, "connection", "connected")]);
        }
        assert_eq!(gate.connections.len(), MAX_CONNECTIONS);
        let client = Client {
            at_ms: NOW + 2 * LOST_MS,
            ..Client::new("new", "192.0.2.1:25")
        };
        run(&mut gate, [client.event(None, "connection", "connected")]);
        assert_eq!(gate.connections.len(), 1);
        for number in 0..2 * MAX_SOURCES as u32 {
            let peer = format!("{}:25", std::net::Ipv4Addr::from(number));
            let client = Client {
                at_ms: NOW + 2 * LOST_MS,
                ..Client::new("x", &peer)
            };
            run(&mut gate, client.refused("x"));
        }
        assert!(gate.sources.len() <= MAX_SOURCES + 1);
        assert!(gate.sources[""].floods());
    }
}
