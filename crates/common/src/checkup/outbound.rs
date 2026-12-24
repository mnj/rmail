//! What the console's deliverability test last found, for the check.
//!
//! The test connects to mail servers of large providers and asks blocklists,
//! which the check itself must not do. `rmail_web` makes it every half hour
//! once there is a domain, or when it is told to, and leaves the outcome where
//! the check finds it.

use std::net::IpAddr;
use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::deliverability::{Deliverability, Listed, Port25, Reach};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Finding {
    Good(Option<String>),
    Bad(String),
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    /// Unix seconds.
    pub at: i64,
    /// Whether other mail servers can be reached.
    pub port25: Finding,
    pub blocklists: Finding,
    /// The addresses mail leaves from.
    pub addresses: Vec<IpAddr>,
}

const NAME: &str = "deliverability";

impl Observed {
    pub fn new(at: i64, outcome: &Deliverability) -> Self {
        Self {
            at,
            port25: port25(&outcome.port25),
            blocklists: blocklists(outcome),
            addresses: outcome
                .addresses
                .iter()
                .map(|entry| entry.address)
                .collect(),
        }
    }

    pub fn save(&self, mail_root: &Path) -> Result<()> {
        super::kept::save(mail_root, NAME, self)
    }

    /// The last one, unless there is none that can be read.
    pub fn load(mail_root: &Path) -> Option<Self> {
        super::kept::load(mail_root, NAME)
    }
}

fn port25(port25: &Port25) -> Finding {
    match (&port25.v4, &port25.v6) {
        (Reach::Open { .. }, _) | (Reach::Unavailable, Reach::Open { .. }) => Finding::Good(None),
        (Reach::Blocked { .. }, Reach::Open { .. }) => Finding::Bad(
            "Port 25 is open over IPv6 only. Most mail servers are reached over IPv4, where it is blocked.".to_string(),
        ),
        (Reach::Blocked { .. }, _) | (Reach::Unavailable, Reach::Blocked { .. }) => Finding::Bad(
            "No other mail server could be reached on port 25, so outgoing mail waits in the queue. Hosting providers often block the port until you ask.".to_string(),
        ),
        (Reach::Unavailable, Reach::Unavailable) => {
            Finding::Bad("This server has no route to the internet.".to_string())
        }
        (Reach::Unknown { error }, _) | (_, Reach::Unknown { error }) => {
            Finding::Unknown(format!("No mail server was found to try: {error}"))
        }
    }
}

fn blocklists(outcome: &Deliverability) -> Finding {
    let lists = outcome
        .addresses
        .iter()
        .flat_map(|address| address.blocklists.iter().map(move |list| (address, list)))
        .collect::<Vec<_>>();
    let listed = lists
        .iter()
        .filter(|(_, list)| list.status == Listed::Listed)
        .map(|(address, list)| format!("{} is on {}", address.address, list.name))
        .collect::<Vec<_>>();
    let unchecked = lists
        .iter()
        .filter(|(_, list)| list.status == Listed::Unknown)
        .count();
    if !listed.is_empty() {
        Finding::Bad(format!(
            "{}. Providers that use the list refuse your mail or put it in the spam folder until the address is removed.",
            super::listed(&listed)
        ))
    } else if lists.is_empty() || unchecked == lists.len() {
        Finding::Unknown("None of the blocklists gave an answer.".to_string())
    } else if unchecked > 0 {
        Finding::Good(Some(format!(
            "Not listed where it could be looked up; {unchecked} of {} lookups got no answer.",
            lists.len()
        )))
    } else {
        Finding::Good(None)
    }
}
