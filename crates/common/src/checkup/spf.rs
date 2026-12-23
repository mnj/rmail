//! What to publish when a domain's SPF record does not cover this server.
//!
//! The record may name others who send for the domain: a newsletter service,
//! the office, a second mail server. Whatever is suggested has to keep them,
//! or following the advice stops mail that arrives today.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mail_auth::common::parse::TxtRecordParser;
use mail_auth::spf::Spf;

/// A longer one fits in no DNS answer, and is nobody's record.
const MAX_CHARS: usize = 2000;

/// How a record ends for everybody it does not name, the strictest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    Fail,
    SoftFail,
    Neutral,
}

impl End {
    fn of(qualifier: char) -> Self {
        match qualifier {
            '-' => Self::Fail,
            '?' => Self::Neutral,
            // `+all` lets anyone send. The mildest that does not is `~all`,
            // which asks receivers to look twice instead of refusing.
            _ => Self::SoftFail,
        }
    }

    fn term(self) -> &'static str {
        match self {
            Self::Fail => "-all",
            Self::SoftFail => "~all",
            Self::Neutral => "?all",
        }
    }
}

/// `term` as qualifier and mechanism; `None` for a modifier (`redirect=`).
fn mechanism(term: &str) -> Option<(char, &str)> {
    let name_ends = term.find([':', '/', '=']).unwrap_or(term.len());
    if term[name_ends..].starts_with('=') {
        return None;
    }
    let first = term.chars().next()?;
    Some(if matches!(first, '+' | '-' | '~' | '?') {
        (first, &term[1..])
    } else {
        ('+', term)
    })
}

fn is_all(term: &str) -> Option<char> {
    mechanism(term)
        .filter(|(_, name)| name.eq_ignore_ascii_case("all"))
        .map(|(qualifier, _)| qualifier)
}

/// The mechanisms that name `addresses`. Literal addresses, because they need
/// no lookup: receivers give up on a record after ten, and an `a:` or `mx`
/// more could be the one that breaks it for everybody.
fn literally(addresses: &[IpAddr]) -> Vec<String> {
    addresses
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(ip) => format!("ip4:{ip}"),
            IpAddr::V6(ip) => format!("ip6:{ip}"),
        })
        .collect()
}

fn add(terms: &mut Vec<String>, term: &str) {
    if !terms.iter().any(|have| have.eq_ignore_ascii_case(term)) {
        terms.push(term.to_string());
    }
}

/// How many names receivers look up for one record before they give up.
pub(super) const MAX_LOOKUPS: usize = 10;

/// The terms of a record that count, with the record each leads to, up to the
/// `all` after which nothing is read. A `redirect=` is only followed without
/// one.
fn lookups_in(record: &str) -> Vec<Option<String>> {
    let mut found = Vec::new();
    let mut redirect = None;
    for term in record.split_whitespace().skip(1) {
        if is_all(term).is_some() {
            return found;
        }
        let target = |value: &str| Some(value.trim_end_matches('.').to_ascii_lowercase());
        match mechanism(term) {
            Some((_, mechanism)) => {
                let (name, value) = mechanism.split_once(':').unwrap_or((mechanism, ""));
                let name = name.split('/').next().unwrap_or(name).to_ascii_lowercase();
                match name.as_str() {
                    "include" => found.push(target(value)),
                    "a" | "mx" | "ptr" | "exists" => found.push(None),
                    _ => {}
                }
            }
            None => {
                if let Some((name, value)) = term.split_once('=')
                    && name.eq_ignore_ascii_case("redirect")
                {
                    redirect = Some(target(value));
                }
            }
        }
    }
    found.extend(redirect);
    found
}

/// The names whose records decide how many lookups `record` takes. One with a
/// macro in it is another for each message.
pub(super) fn targets(record: &str) -> Vec<String> {
    lookups_in(record)
        .into_iter()
        .flatten()
        .filter(|name| !name.is_empty() && !name.contains('%'))
        .collect()
}

/// Whether receivers give up on `record` because it, with the records in
/// `included` that it leads to, takes more than [`MAX_LOOKUPS`]. One that
/// could not be read counts as what it is at least, a single one.
pub(super) fn takes_too_many(record: &str, included: &BTreeMap<String, String>) -> bool {
    // Each round reads one record that was counted, so a circle of them ends.
    let mut count = 0;
    let mut left = vec![record];
    while let Some(record) = left.pop() {
        for target in lookups_in(record) {
            count += 1;
            if count > MAX_LOOKUPS {
                return true;
            }
            left.extend(
                target
                    .and_then(|name| included.get(&name))
                    .map(String::as_str),
            );
        }
    }
    false
}

/// The names that `record` leads to and that have no record in `included`.
pub(super) fn unread(record: &str, included: &BTreeMap<String, String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut left = vec![record];
    while let Some(record) = left.pop() {
        for name in targets(record) {
            if seen.insert(name.clone()) {
                left.extend(included.get(&name).map(String::as_str));
            }
        }
    }
    seen.into_iter()
        .filter(|name| !included.contains_key(name))
        .collect()
}

/// `addresses` as they stand in a record.
pub(super) fn terms(addresses: &[IpAddr]) -> String {
    literally(addresses).join(" ")
}

/// Whether receivers cannot make sense of `record`, and so ignore all of it.
pub(super) fn is_broken(record: &str) -> bool {
    let known = |term: &str| {
        // Modifiers that nobody knows are allowed, mechanisms are not.
        let Some((_, mechanism)) = mechanism(term) else {
            return true;
        };
        let (name, value) = mechanism.split_once(':').unwrap_or((mechanism, ""));
        let name = name.split('/').next().unwrap_or(name).to_ascii_lowercase();
        let address = value.split('/').next().unwrap_or(value);
        match name.as_str() {
            "all" | "a" | "mx" | "ptr" => true,
            "include" | "exists" => !value.is_empty(),
            "ip4" => address.parse::<Ipv4Addr>().is_ok(),
            "ip6" => address.parse::<Ipv6Addr>().is_ok(),
            _ => false,
        }
    };
    Spf::parse(record.as_bytes()).is_err() || !record.split_whitespace().skip(1).all(known)
}

/// A record for a domain that has none.
pub(super) fn first(addresses: &[IpAddr]) -> String {
    let mut terms = literally(addresses);
    terms.insert(0, "v=spf1".to_string());
    terms.push("-all".to_string());
    terms.join(" ")
}

/// One record that lets `addresses` send, and everyone `published` lets
/// send. `None` when that takes a person: the text is no SPF, or one of
/// several records shuts out what another may let in.
///
/// Only `+all` is not kept, which names nobody.
pub(super) fn merged(published: &[String], addresses: &[IpAddr]) -> Option<String> {
    let length = published.iter().map(String::len).sum::<usize>();
    let clean = |text: &String| text.bytes().all(|b| b == b' ' || b.is_ascii_graphic());
    if published.is_empty() || length > MAX_CHARS || !published.iter().all(clean) {
        return None;
    }
    // In front, so that nothing in the record decides before they are read.
    let mut terms = literally(addresses);
    if let [only] = published {
        for term in only.split_whitespace().skip(1) {
            match is_all(term) {
                Some('+') => add(&mut terms, End::SoftFail.term()),
                _ => add(&mut terms, term),
            }
        }
    } else {
        let mut end = End::Fail;
        for record in published {
            let mut ending = None;
            let mut redirect = None;
            for term in record.split_whitespace().skip(1) {
                if let Some(qualifier) = is_all(term) {
                    // Nothing after it counts.
                    ending = Some(End::of(qualifier));
                    break;
                }
                match mechanism(term) {
                    Some(('+', _)) => add(&mut terms, term),
                    Some(_) => return None,
                    None => {
                        redirect = redirect.or_else(|| {
                            let (name, target) = term.split_once('=')?;
                            name.eq_ignore_ascii_case("redirect")
                                .then(|| format!("include:{target}"))
                        });
                    }
                }
            }
            end = end.max(match (ending, redirect) {
                (Some(ending), _) => ending,
                (None, Some(include)) => {
                    add(&mut terms, &include);
                    End::SoftFail
                }
                (None, None) => End::Neutral,
            });
        }
        terms.push(end.term().to_string());
    }
    terms.insert(0, "v=spf1".to_string());
    Some(terms.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_there_is_kept() {
        let own = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let one = |record: &str| merged(&[record.to_string()], &own).unwrap();
        let ours = "v=spf1 ip4:192.0.2.1 ip6:2001:db8::1";
        for (record, rest) in [
            (
                "v=spf1 include:_spf.example.net -all",
                "include:_spf.example.net -all",
            ),
            ("v=spf1", ""),
            ("V=SPF1 a mx/24 ~all", "a mx/24 ~all"),
            (
                "v=spf1 redirect=_spf.example.net",
                "redirect=_spf.example.net",
            ),
            // A sender that is shut out on purpose stays so.
            (
                "v=spf1 -ip4:198.51.100.7 a ?all",
                "-ip4:198.51.100.7 a ?all",
            ),
            ("v=spf1 a +all", "a ~all"),
            ("v=spf1 all", "~all"),
            ("v=spf1 IP4:192.0.2.1 -all", "-all"),
        ] {
            assert_eq!(one(record), format!("{ours} {rest}").trim_end(), "{record}");
        }
    }

    #[test]
    fn several_records_become_one() {
        let two = |a: &str, b: &str| merged(&[a.to_string(), b.to_string()], &[]);
        for (a, b, expected) in [
            (
                "v=spf1 mx -all",
                "v=spf1 include:x.example ~all",
                "v=spf1 mx include:x.example ~all",
            ),
            ("v=spf1 mx a -all", "v=spf1 MX -all", "v=spf1 mx a -all"),
            ("v=spf1 mx", "v=spf1 a -all", "v=spf1 mx a ?all"),
            (
                "v=spf1 a redirect=x.example",
                "v=spf1 mx -all exp=why.example",
                "v=spf1 a include:x.example mx ~all",
            ),
        ] {
            assert_eq!(two(a, b).as_deref(), Some(expected));
        }
        assert_eq!(two("v=spf1 -a mx -all", "v=spf1 a -all"), None);
    }

    #[test]
    fn mistakes_are_seen() {
        for fine in [
            "v=spf1",
            "v=spf1 mx/24//64 a:mail.example.com/28 ptr ~ALL",
            "V=SPF1 IP4:192.0.2.0/24 ip6:2001:db8::/32 -exists:%{i}.example.net -all",
            "v=spf1 include:_spf.example.net ra=postmaster redirect=example.net",
        ] {
            assert!(!is_broken(fine), "{fine}");
        }
        for broken in [
            "v=spf1 includ:_spf.example.net -all",
            "v=spf1 include: -all",
            "v=spf1 ip4:192.0.2 -all",
            "v=spf1 ip4:2001:db8::1 -all",
            "v=spf1 192.0.2.1 -all",
        ] {
            assert!(is_broken(broken), "{broken}");
        }
    }

    #[test]
    fn nothing_is_made_of_nonsense() {
        for text in ["v=spf1 \u{1b}[2J -all", "v=spf1 é"] {
            assert_eq!(merged(&[text.to_string()], &[]), None);
        }
        assert_eq!(merged(&["v=spf1 ".repeat(5000)], &[]), None);
        assert_eq!(merged(&[], &[]), None);
        // Terms that are only punctuation do not make it panic.
        merged(&["v=spf1 = : / + - =all é".replace('é', "~")], &[]).unwrap();
    }
}
