use std::cmp::Ordering;

use rmail_common::address_list::{self, Mailbox};
use rmail_common::mime_section::{decode_words, header_bytes, header_text};
use unicode_normalization::UnicodeNormalization;

use crate::parser::{SortCriterion, SortKey};

#[derive(Debug)]
pub(crate) struct SortRecord {
    pub(crate) seq: u64,
    pub(crate) uid: u64,
    arrival: i64,
    date: i64,
    size: usize,
    cc: String,
    display_from: String,
    display_to: String,
    from: String,
    subject: String,
    to: String,
}

impl SortRecord {
    pub(crate) fn from_message(seq: u64, uid: u64, internal_date: i64, data: &[u8]) -> Self {
        let first_address =
            |name| header_bytes(data, name).and_then(|value| address_list::first_mailbox(&value));
        let (from, to, cc) = (
            first_address("From"),
            first_address("To"),
            first_address("Cc"),
        );
        Self {
            seq,
            uid,
            arrival: internal_date,
            date: sent_date(data).unwrap_or(internal_date),
            size: data.len(),
            cc: normalized_mailbox(cc.as_ref()),
            display_from: display_name(from.as_ref()),
            display_to: display_name(to.as_ref()),
            from: normalized_mailbox(from.as_ref()),
            subject: normalized_string(base_subject(
                &header_text(data, "Subject").unwrap_or_default(),
            )),
            to: normalized_mailbox(to.as_ref()),
        }
    }
}

pub(crate) fn compare_records(
    left: &SortRecord,
    right: &SortRecord,
    criteria: &[SortCriterion],
) -> Ordering {
    for criterion in criteria {
        let ordering = match criterion.key {
            SortKey::Arrival => left.arrival.cmp(&right.arrival),
            SortKey::Cc => left.cc.cmp(&right.cc),
            SortKey::Date => left.date.cmp(&right.date),
            SortKey::DisplayFrom => left.display_from.cmp(&right.display_from),
            SortKey::DisplayTo => left.display_to.cmp(&right.display_to),
            SortKey::From => left.from.cmp(&right.from),
            SortKey::Size => left.size.cmp(&right.size),
            SortKey::Subject => left.subject.cmp(&right.subject),
            SortKey::To => left.to.cmp(&right.to),
        };
        if ordering != Ordering::Equal {
            return if criterion.reverse {
                ordering.reverse()
            } else {
                ordering
            };
        }
    }
    left.seq.cmp(&right.seq)
}

/// The time in the Date header, when it has a valid one.
pub(crate) fn sent_date(data: &[u8]) -> Option<i64> {
    let value = header_text(data, "Date")?;
    chrono::DateTime::parse_from_rfc2822(&value)
        .ok()
        .map(|date| date.timestamp())
}

pub(crate) fn normalized_string(value: &str) -> String {
    value.nfkd().flat_map(char::to_lowercase).collect()
}

fn normalized_mailbox(mailbox: Option<&Mailbox>) -> String {
    mailbox
        .map(|mailbox| normalized_string(&decode_words(&mailbox.local)))
        .unwrap_or_default()
}

/// RFC 5957 section 2: the first mailbox's display name, or its address
/// when it has none.
fn display_name(mailbox: Option<&Mailbox>) -> String {
    let Some(mailbox) = mailbox else {
        return String::new();
    };
    let display = match &mailbox.name {
        Some(name) => decode_words(name),
        None if mailbox.host.is_empty() => decode_words(&mailbox.local),
        None => mailbox.address(),
    };
    normalized_string(display.trim())
}

/// The subject without reply and forward markers (RFC 5256 section 2.1).
/// Every step only shortens the slice, so the work is linear however many
/// markers there are.
pub(crate) fn base_subject(subject: &str) -> &str {
    let mut value = subject.trim();
    loop {
        let before = value.len();
        while let Some(rest) = strip_end_ignore_case(value, "(fwd)") {
            value = rest.trim_end();
        }
        let forwarded =
            strip_start_ignore_case(value, "[fwd:").and_then(|inner| inner.strip_suffix(']'));
        value = match forwarded {
            Some(inner) => inner.trim(),
            None => strip_subject_prefixes(value),
        };
        if value.len() == before {
            return value;
        }
    }
}

fn strip_subject_prefixes(subject: &str) -> &str {
    let mut value = subject.trim_start();
    loop {
        let before = value.len();
        if value.starts_with('[')
            && let Some(end) = value.find(']')
            && end + 1 < value.len()
        {
            // Kept when it is all there is.
            value = value[end + 1..].trim_start();
        }
        for leader in ["re", "fwd", "fw"] {
            if let Some(tail) = strip_start_ignore_case(value, leader)
                .and_then(|tail| tail.trim_start().strip_prefix(':'))
            {
                value = tail.trim_start();
                break;
            }
        }
        if value.len() == before {
            return value;
        }
    }
}

fn strip_start_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = value.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn strip_end_ignore_case<'a>(value: &'a str, suffix: &str) -> Option<&'a str> {
    let (rest, end) = value.split_at_checked(value.len().checked_sub(suffix.len())?)?;
    end.eq_ignore_ascii_case(suffix).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_subjects_lose_reply_and_forward_markers() {
        assert_eq!(base_subject(" Re: [list] Fwd: topic (fwd) "), "topic");
        assert_eq!(base_subject("[Fwd: RE: [fwd: topic]] (FWD)"), "topic");
        assert_eq!(base_subject("Regarding: topic"), "Regarding: topic");
        assert_eq!(base_subject("Re: [topic]"), "[topic]");
        // Markers are compared inside multi-byte text without splitting it.
        for subject in ["ééééé", "a€€€€", "€", "(€wd)"] {
            assert_eq!(base_subject(subject), subject);
        }
    }

    #[test]
    fn base_subjects_take_linear_time() {
        for marker in ["re:", "[x]", "[fwd:", "(fwd)", "[", "fw : "] {
            let subject = marker.repeat(400_000);
            let started = std::time::Instant::now();
            base_subject(&subject);
            assert!(started.elapsed().as_secs() < 10, "{marker}");
        }
        let nested = format!("{}topic{}", "[fwd:".repeat(200_000), "]".repeat(200_000));
        assert_eq!(base_subject(&nested), "topic");
    }

    #[test]
    fn display_keys_use_the_display_name_or_the_address() {
        let display_name = |value: Option<&str>| {
            display_name(
                value
                    .and_then(|value| address_list::first_mailbox(value.as_bytes()))
                    .as_ref(),
            )
        };
        assert_eq!(
            display_name(Some("\"Doe, John\" <john@example.test>")),
            "doe, john"
        );
        assert_eq!(
            display_name(Some("\"Zoe Adams\" <a@example.test>")),
            "zoe adams"
        );
        assert_eq!(display_name(Some("<bob@example.test>")), "bob@example.test");
        assert_eq!(
            display_name(Some("carol@example.test, Dave <d@x>")),
            "carol@example.test"
        );
        assert_eq!(
            display_name(Some("=?UTF-8?Q?=C3=85se?= <a@x>")),
            "a\u{30a}se"
        );
        assert_eq!(display_name(None), "");
        let zoe = SortRecord::from_message(1, 1, 0, b"From: Zoe <a@example.test>\r\n\r\n");
        let bob = SortRecord::from_message(2, 2, 0, b"From: <bob@example.test>\r\n\r\n");
        let by_display = [SortCriterion {
            key: SortKey::DisplayFrom,
            reverse: false,
        }];
        let by_mailbox = [SortCriterion {
            key: SortKey::From,
            reverse: false,
        }];
        assert_eq!(compare_records(&bob, &zoe, &by_display), Ordering::Less);
        assert_eq!(compare_records(&zoe, &bob, &by_mailbox), Ordering::Less);
    }

    #[test]
    fn compares_multiple_keys_and_uses_sequence_as_final_tie_breaker() {
        let first = SortRecord::from_message(
            2,
            20,
            200,
            b"Date: Tue, 2 Jan 2024 00:00:00 +0000\r\nSubject: Re: Zebra\r\n\r\n",
        );
        let second = SortRecord::from_message(
            1,
            10,
            100,
            b"Date: Mon, 1 Jan 2024 00:00:00 +0000\r\nSubject: zebra\r\n\r\n",
        );
        let criteria = [SortCriterion {
            key: SortKey::Subject,
            reverse: false,
        }];
        assert_eq!(
            compare_records(&first, &second, &criteria),
            Ordering::Greater
        );
    }
}
