//! Match types and comparators (RFC 5228 section 2.7, RFC 5231).

use std::cmp::Ordering;

use crate::Error;
use crate::ast::{Comparator, Match, MatchKind, Rel};

/// How much a script may read and compare in one run, about one unit per
/// byte. Scripts come from users and messages from strangers, and a megabyte
/// of tests over a large body would otherwise hold a delivery for hours. A
/// run that reaches the limit fails, which keeps the message.
const MAX_WORK: u64 = 2 << 30;

#[derive(Default)]
pub(crate) struct Work(u64);

impl Work {
    pub(crate) fn spend(&mut self, units: usize) -> Result<(), Error> {
        self.0 = self.0.saturating_add(units as u64);
        if self.0 > MAX_WORK {
            return Err(Error::Limit("the script does too much work"));
        }
        Ok(())
    }
}

/// Whether one of `values` matches one of `keys`.
pub(crate) fn matches_any<S: AsRef<str>>(
    work: &mut Work,
    m: &Match,
    values: &[S],
    keys: &[String],
) -> Result<bool, Error> {
    if let MatchKind::Count(rel) = m.kind {
        return Ok(count_matches(rel, values.len(), keys));
    }
    let fold = |s: &str| match m.cmp {
        Comparator::Octet => s.to_string(),
        _ => s.to_ascii_lowercase(),
    };
    let substring = matches!(m.kind, MatchKind::Contains | MatchKind::Matches);
    let keys: Vec<String> = if substring {
        keys.iter().map(|key| fold(key)).collect()
    } else {
        keys.to_vec()
    };
    for value in values {
        let value = value.as_ref();
        let folded = if substring {
            fold(value)
        } else {
            String::new()
        };
        for key in &keys {
            work.spend(value.len() + key.len() + 1)?;
            let found = match m.kind {
                MatchKind::Is => order(m.cmp, value, key) == Ordering::Equal,
                MatchKind::Value(rel) => rel_holds(rel, order(m.cmp, value, key)),
                MatchKind::Contains => folded.contains(key.as_str()),
                MatchKind::Matches => glob(work, &folded, key)?,
                MatchKind::Count(_) => false,
            };
            if found {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `:count` against `keys`, which are numbers.
pub(crate) fn count_matches(rel: Rel, count: usize, keys: &[String]) -> bool {
    keys.iter()
        .any(|key| numeric(key).is_some_and(|limit| rel_holds(rel, (count as u128).cmp(&limit))))
}

fn rel_holds(rel: Rel, ordering: Ordering) -> bool {
    match rel {
        Rel::Gt => ordering == Ordering::Greater,
        Rel::Ge => ordering != Ordering::Less,
        Rel::Lt => ordering == Ordering::Less,
        Rel::Le => ordering != Ordering::Greater,
        Rel::Eq => ordering == Ordering::Equal,
        Rel::Ne => ordering != Ordering::Equal,
    }
}

/// Leading decimal digits, per i;ascii-numeric. `None` means no number.
fn numeric(s: &str) -> Option<u128> {
    let digits: &str = &s[..s.bytes().take_while(u8::is_ascii_digit).count()];
    if digits.is_empty() {
        None
    } else {
        Some(digits.parse().unwrap_or(u128::MAX))
    }
}

fn order(cmp: Comparator, a: &str, b: &str) -> Ordering {
    match cmp {
        Comparator::Octet => a.cmp(b),
        Comparator::AsciiCasemap => a
            .bytes()
            .map(|c| c.to_ascii_lowercase())
            .cmp(b.bytes().map(|c| c.to_ascii_lowercase())),
        // Strings without a number sort after every number and equal each other.
        Comparator::AsciiNumeric => match (numeric(a), numeric(b)) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
    }
}

/// `*` matches any run, `?` any one character, `\x` a literal `x`.
fn glob(work: &mut Work, text: &str, pattern: &str) -> Result<bool, Error> {
    enum P {
        Star,
        Any,
        Lit(char),
    }
    let mut tokens = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        tokens.push(match c {
            '*' => P::Star,
            '?' => P::Any,
            '\\' => P::Lit(chars.next().unwrap_or('\\')),
            c => P::Lit(c),
        });
    }
    // Byte offset in `text` and index in `tokens`.
    let (mut t, mut p) = (0, 0);
    // The last `*` and where the text after its run starts.
    let mut star: Option<(usize, usize)> = None;
    let mut steps = 0;
    while let Some(c) = text[t..].chars().next() {
        steps += 1;
        if steps == 4096 {
            // A step costs several times what comparing a byte does.
            work.spend(8 * steps)?;
            steps = 0;
        }
        match tokens.get(p) {
            Some(P::Star) => {
                star = Some((p, t));
                p += 1;
            }
            Some(P::Any) => {
                t += c.len_utf8();
                p += 1;
            }
            Some(P::Lit(wanted)) if *wanted == c => {
                t += c.len_utf8();
                p += 1;
            }
            _ => match star {
                // Let the last `*` take one character more and go on after it.
                Some((star_p, star_t)) => {
                    let skipped = text[star_t..].chars().next().map_or(1, char::len_utf8);
                    star = Some((star_p, star_t + skipped));
                    t = star_t + skipped;
                    p = star_p + 1;
                }
                None => return Ok(false),
            },
        }
    }
    Ok(tokens[p..].iter().all(|token| matches!(token, P::Star)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob(text: &str, pattern: &str) -> bool {
        super::glob(&mut Work::default(), text, pattern).unwrap()
    }

    #[test]
    fn glob_semantics() {
        assert!(glob("hello", "h*o"));
        assert!(glob("hello", "*"));
        assert!(glob("", "*"));
        assert!(glob("hello", "he?lo"));
        assert!(!glob("hello", "he?o"));
        assert!(glob("a*b", "a\\*b"));
        assert!(!glob("axb", "a\\*b"));
        assert!(glob("abcabc", "*abc"));
        assert!(!glob("abcab", "*abc"));
        assert!(glob("x", "x**"));
        assert!(glob("blåbær", "bl?b?r"));
        assert!(glob("blåbærgrød", "*b?r*d"));
        assert!(!glob("blåbær", "*b?"));
    }

    #[test]
    fn a_pattern_that_backtracks_reaches_the_work_limit() {
        let text = "a".repeat(1 << 20);
        let pattern = format!("*{}b", "a".repeat(1 << 13));
        assert!(matches!(
            // Most of the allowance is gone already, so the test is quick.
            super::glob(&mut Work(MAX_WORK - (100 << 20)), &text, &pattern),
            Err(Error::Limit(_))
        ));
    }
}
