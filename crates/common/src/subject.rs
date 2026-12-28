//! What a subject is about, without what replies and forwards put around it.

/// The markers of RFC 5256.
const MARKERS: &[&str] = &["re", "fwd", "fw"];

/// Those, and what mail programs in other languages write instead.
const MARKERS_ANYWHERE: &[&str] = &[
    "re",
    "fwd",
    "fw",
    "aw",
    "antw",
    "antwort",
    "wg",
    "sv",
    "vs",
    "vb",
    "vl",
    "ref",
    "rv",
    "res",
    "enc",
    "tr",
    "r",
    "i",
    "rif",
    "odp",
    "pd",
    "ynt",
    "ilt",
    "vá",
    "továbbítás",
    "απ",
    "πρθ",
    "回复",
    "答复",
    "回覆",
    "转发",
    "轉寄",
    "返信",
    "転送",
];

/// The subject without reply and forward markers (RFC 5256 section 2.1).
/// Every step only shortens the slice, so the work is linear however many
/// markers there are.
pub fn base_subject(subject: &str) -> &str {
    without(subject, MARKERS)
}

/// What decides whether two messages of one thread are about the same: the
/// subject without the markers of any language, in lower case. Empty when it
/// says nothing, like the `...` in place of an encrypted one.
pub fn topic(subject: &str) -> String {
    let base = without(subject, MARKERS_ANYWHERE);
    if !base.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    let words = base.split_whitespace().collect::<Vec<_>>();
    words.join(" ").to_lowercase()
}

fn without<'a>(subject: &'a str, markers: &[&str]) -> &'a str {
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
            None => strip_prefixes(value, markers),
        };
        if value.len() == before {
            return value;
        }
    }
}

fn strip_prefixes<'a>(subject: &'a str, markers: &[&str]) -> &'a str {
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
        let tail = markers.iter().find_map(|marker| {
            strip_start_ignore_case(value, marker)?
                .trim_start()
                .strip_prefix([':', '\u{ff1a}'])
        });
        if let Some(tail) = tail {
            value = tail.trim_start();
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
        // Those of RFC 5256 and no others: IMAP sorts and threads by them.
        assert_eq!(base_subject("AW: topic"), "AW: topic");
        // Markers are compared inside multi-byte text without splitting it.
        for subject in ["ééééé", "a€€€€", "€", "(€wd)"] {
            assert_eq!(base_subject(subject), subject);
        }
    }

    #[test]
    fn base_subjects_take_linear_time() {
        for marker in ["re:", "[x]", "[fwd:", "(fwd)", "[", "fw : ", "r"] {
            let subject = marker.repeat(400_000);
            let started = std::time::Instant::now();
            base_subject(&subject);
            topic(&subject);
            assert!(started.elapsed().as_secs() < 10, "{marker}");
        }
        let nested = format!("{}topic{}", "[fwd:".repeat(200_000), "]".repeat(200_000));
        assert_eq!(base_subject(&nested), "topic");
    }

    #[test]
    fn topics_are_the_same_in_every_language() {
        for subject in [
            "Lunch  on Friday",
            "Re: AW: lunch on friday",
            "SV: VS: Lunch on\tFriday (fwd)",
            "[office] Antw: Lunch on Friday",
            "回复：Lunch on Friday",
            "R: I: Lunch on Friday",
        ] {
            assert_eq!(topic(subject), "lunch on friday", "{subject}");
        }
        assert_eq!(topic("Rental: Friday"), "rental: friday");
        for nothing in ["", "...", "Re: ...", "Re:", "[...]", "--"] {
            assert_eq!(topic(nothing), "", "{nothing}");
        }
    }
}
