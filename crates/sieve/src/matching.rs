//! Match types and comparators (RFC 5228 section 2.7, RFC 5231).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::ops::Range;
use std::time::{Duration, Instant};

use crate::Error;
use crate::ast::{Comparator, Match, MatchKind, Rel};
use crate::text::MAX_MATCH_VALUES;

/// How much a script may do in one run. A unit is about a nanosecond: a byte
/// compared, a sixteenth of a small allocation. Scripts come from users and
/// messages from strangers, and a megabyte of tests over a large body would
/// otherwise hold a delivery for hours. A run that reaches the limit fails,
/// which keeps the message.
///
/// Whatever grows with the script or the message is charged before it is
/// done, unless its result is kept for the rest of the run.
const MAX_WORK: u64 = 2 << 30;

/// The last resort, for work that costs more than it is charged for and for
/// a machine that is busy.
const MAX_TIME: Duration = Duration::from_secs(4);
/// Units between two looks at the clock.
const CLOCK_INTERVAL: u64 = 1 << 18;

/// Characters a variable holds; longer values are cut (RFC 5229 section 6
/// asks for 4000).
const MAX_VALUE_CHARS: usize = 4096;

pub(crate) struct Work {
    units: u64,
    looked_at: u64,
    deadline: Instant,
}

impl Work {
    pub(crate) fn new() -> Self {
        Self {
            units: 0,
            looked_at: 0,
            deadline: Instant::now() + MAX_TIME,
        }
    }

    pub(crate) fn spend(&mut self, units: usize) -> Result<(), Error> {
        self.units = self.units.saturating_add(units as u64);
        if self.units > MAX_WORK {
            return Err(Error::Limit("the script does too much work"));
        }
        if self.units - self.looked_at >= CLOCK_INTERVAL {
            self.looked_at = self.units;
            if Instant::now() > self.deadline {
                return Err(Error::Limit("the script takes too long"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl Work {
    pub(crate) fn units(&self) -> u64 {
        self.units
    }
}

/// What handling `strings` one by one costs, allocations included.
pub(crate) fn cost<S: AsRef<str>>(strings: &[S]) -> usize {
    strings.iter().map(|s| s.as_ref().len() + 32).sum()
}

/// The text `${0}`, `${1}` and so on stand for after a match.
pub(crate) type Captured = Vec<String>;

/// Whether one of `values` matches one of `keys`: `None` when none does,
/// otherwise what the wildcards of the first match stood for (empty for
/// match types without any).
pub(crate) fn matches_any<S: AsRef<str>>(
    work: &mut Work,
    m: &Match,
    values: &[S],
    keys: &[String],
) -> Result<Option<Captured>, Error> {
    work.spend(cost(keys))?;
    if let MatchKind::Count(rel) = m.kind {
        return Ok(count_matches(rel, values.len(), keys).then(Vec::new));
    }
    let substring = matches!(m.kind, MatchKind::Contains | MatchKind::Matches);
    fn fold(s: &str, cmp: Comparator, substring: bool) -> Cow<'_, str> {
        match cmp {
            Comparator::Octet => s.into(),
            _ if substring => s.to_ascii_lowercase().into(),
            _ => s.into(),
        }
    }
    let keys: Vec<Cow<'_, str>> = keys.iter().map(|k| fold(k, m.cmp, substring)).collect();
    let patterns: Vec<Pattern> = match m.kind {
        MatchKind::Matches => {
            // Several times the size of the key, in time and memory.
            work.spend(8 * cost(&keys))?;
            keys.iter().map(|key| Pattern::new(key)).collect()
        }
        _ => Vec::new(),
    };
    let mut wildcards = Vec::new();
    for value in values {
        let value = value.as_ref();
        work.spend(value.len() + 32)?;
        let folded = fold(value, m.cmp, substring);
        for (index, key) in keys.iter().enumerate() {
            let found = match m.kind {
                MatchKind::Matches => {
                    if glob(work, &folded, &patterns[index], &mut wildcards)? {
                        let runs = &wildcards[..wildcards.len().min(MAX_MATCH_VALUES)];
                        work.spend(4 * value.len() + 64 * (runs.len() + 1))?;
                        // Folding ASCII case moves nothing, so the positions
                        // hold in the value as it was.
                        let captured = std::iter::once(value)
                            .chain(runs.iter().map(|run| &value[run.clone()]))
                            .map(|text| truncated(text).to_string())
                            .collect();
                        return Ok(Some(captured));
                    }
                    false
                }
                _ => {
                    // Searching prepares the key each time.
                    work.spend(value.len() + 4 * key.len() + 32)?;
                    match m.kind {
                        MatchKind::Is => order(m.cmp, value, key) == Ordering::Equal,
                        MatchKind::Value(rel) => rel_holds(rel, order(m.cmp, value, key)),
                        MatchKind::Contains => folded.contains(key.as_ref()),
                        MatchKind::Matches | MatchKind::Count(_) => false,
                    }
                }
            };
            if found {
                return Ok(Some(Vec::new()));
            }
        }
    }
    Ok(None)
}

/// As much of `text` as a variable holds.
pub(crate) fn truncated(text: &str) -> &str {
    match text.char_indices().nth(MAX_VALUE_CHARS) {
        Some((end, _)) => &text[..end],
        None => text,
    }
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

/// A `:matches` key: `*` is any run, `?` any one character, `\\x` a literal
/// `x`.
struct Pattern {
    tokens: Vec<Token>,
    wildcards: usize,
}

/// The wildcards are numbered.
enum Token {
    Star(usize),
    Any(usize),
    Lit(char),
}

impl Pattern {
    fn new(key: &str) -> Self {
        let mut wildcards = 0;
        let mut tokens = Vec::with_capacity(key.len());
        let mut chars = key.chars();
        while let Some(c) = chars.next() {
            tokens.push(match c {
                '*' => Token::Star(wildcards),
                '?' => Token::Any(wildcards),
                '\\' => Token::Lit(chars.next().unwrap_or('\\')),
                c => Token::Lit(c),
            });
            if matches!(c, '*' | '?') {
                wildcards += 1;
            }
        }
        Self { tokens, wildcards }
    }
}

/// Whether the whole of `text` matches. Leaves in `wildcards` where each one
/// matched; every `*` takes as little as it can.
fn glob(
    work: &mut Work,
    text: &str,
    pattern: &Pattern,
    wildcards: &mut Vec<Range<usize>>,
) -> Result<bool, Error> {
    work.spend(4 * pattern.wildcards + 32)?;
    wildcards.clear();
    wildcards.resize(pattern.wildcards, 0..0);
    let mut steps = 0;
    let found = walk(work, &mut steps, text, &pattern.tokens, wildcards)?;
    work.spend(STEP * steps)?;
    Ok(found)
}

/// A step costs several times what comparing a byte does.
const STEP: usize = 8;

/// `steps` holds the ones not charged yet.
fn walk(
    work: &mut Work,
    steps: &mut usize,
    text: &str,
    tokens: &[Token],
    wildcards: &mut [Range<usize>],
) -> Result<bool, Error> {
    // Byte offset in `text` and index in `tokens`.
    let (mut t, mut p) = (0, 0);
    // The last `*` and where the text after its run starts.
    let mut star: Option<(usize, usize)> = None;
    while let Some(c) = text[t..].chars().next() {
        *steps += 1;
        if *steps == 4096 {
            work.spend(STEP * std::mem::take(steps))?;
        }
        match tokens.get(p) {
            Some(Token::Star(n)) => {
                star = Some((p, t));
                wildcards[*n] = t..t;
                p += 1;
            }
            Some(Token::Any(n)) => {
                wildcards[*n] = t..t + c.len_utf8();
                t += c.len_utf8();
                p += 1;
            }
            Some(Token::Lit(wanted)) if *wanted == c => {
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
                    if let Token::Star(n) = tokens[star_p] {
                        wildcards[n].end = t;
                    }
                }
                None => return Ok(false),
            },
        }
    }
    for token in &tokens[p..] {
        match token {
            Token::Star(n) => wildcards[*n] = t..t,
            _ => return Ok(false),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(text: &str, pattern: &str) -> Option<Vec<String>> {
        let mut found = Vec::new();
        super::glob(&mut Work::new(), text, &Pattern::new(pattern), &mut found)
            .unwrap()
            .then(|| found.into_iter().map(|run| text[run].to_string()).collect())
    }

    fn glob(text: &str, pattern: &str) -> bool {
        runs(text, pattern).is_some()
    }

    #[test]
    fn wildcards_take_as_little_as_they_can() {
        let runs = |text: &str, pattern: &str| runs(text, pattern).unwrap();
        assert_eq!(runs("a-b-c", "*-*"), ["a", "b-c"]);
        assert_eq!(runs("a-b-c", "*-?"), ["a-b", "c"]);
        assert_eq!(runs("blå bær", "bl? b*"), ["å", "ær"]);
        assert_eq!(runs("abc", "**c*"), ["", "ab", ""]);
        assert_eq!(runs("", "**"), ["", ""]);
        assert_eq!(runs("xaxbxax", "*a*a*"), ["x", "xbx", "x"]);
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
        // Most of the allowance is gone already, so the test is quick.
        let mut work = Work::new();
        work.units = MAX_WORK - (100 << 20);
        assert!(matches!(
            super::glob(&mut work, &text, &Pattern::new(&pattern), &mut Vec::new()),
            Err(Error::Limit(_))
        ));
    }

    /// Short matches are charged too, not only every 4096 steps.
    #[test]
    fn every_step_of_a_match_is_charged() {
        let mut work = Work::new();
        let pattern = Pattern::new(&format!("*{}b", "a".repeat(62)));
        super::glob(&mut work, &"a".repeat(124), &pattern, &mut Vec::new()).unwrap();
        assert!(work.units >= (STEP * 62 * 62) as u64, "{}", work.units);
    }

    #[test]
    fn a_run_has_a_time_limit() {
        let mut work = Work::new();
        work.deadline = Instant::now() - Duration::from_millis(1);
        work.spend(1).unwrap();
        assert!(matches!(
            work.spend(CLOCK_INTERVAL as usize),
            Err(Error::Limit(_))
        ));
    }
}
