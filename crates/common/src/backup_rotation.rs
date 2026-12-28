//! Which backups go when there is a new one: the same rule for the folder on
//! this server and for the copies elsewhere.
//!
//! Counted are days, not files. Anybody who can ask for a backup can ask for
//! ten in a row, and that must not cost the ones of the days before.

use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, TimeZone};
use std::collections::BTreeSet;

/// When the backup called `name` was made (UTC), or `None` if it has another
/// name than rMail gives them.
fn made_at(name: &str) -> Option<NaiveDateTime> {
    let stamp = name.strip_prefix("rmail-")?.strip_suffix(".tar.zst")?;
    // The parser would take a shorter year or a sign as well.
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    let (day, time) = stamp.split_once('-')?;
    if day.len() != 8 || time.len() != 6 || !digits(day) || !digits(time) {
        return None;
    }
    NaiveDateTime::parse_from_str(stamp, "%Y%m%d-%H%M%S").ok()
}

/// Whether a backup has the name that [`crate::backup::create_in_dir`] gives.
pub(crate) fn is_dated(name: &str) -> bool {
    made_at(name).is_some()
}

/// The backups among `names` that can go now that there is `made`, so that
/// `keep` stay (0 keeps all):
///
/// - The newest of each of the last `keep` days that have one. Days without a
///   backup do not count, so a server that was off for weeks loses none.
/// - Then others, the newest first, for as long as there are fewer than `keep`.
///
/// Those with a later date than `made` were made while the clock was wrong,
/// or it is wrong now. Nobody can tell, so the two sides are counted
/// separately, and neither takes the place of the other. `made` always stays,
/// and so does whatever has a name that rMail does not give.
pub(crate) fn surplus(names: &[String], made: &str, keep: usize) -> Vec<String> {
    surplus_in(&Local, names, made, keep)
}

/// With days as they are in `zone`: the nightly backup is made at the same
/// time of the day there, which can be just before or after midnight in UTC.
fn surplus_in<Z: TimeZone>(zone: &Z, names: &[String], made: &str, keep: usize) -> Vec<String> {
    let Some(newest) = made_at(made).filter(|_| keep > 0) else {
        return Vec::new();
    };
    let day = |at: NaiveDateTime| -> NaiveDate {
        let there: DateTime<Z> = zone.from_utc_datetime(&at);
        there.date_naive()
    };
    // A storage elsewhere may not list yet what has just arrived there.
    let mut known: Vec<(NaiveDateTime, &str)> = names
        .iter()
        .map(String::as_str)
        .chain([made])
        .filter_map(|name| Some((made_at(name)?, name)))
        .collect();
    known.sort_unstable_by(|a, b| b.cmp(a));
    known.dedup();
    let (later, upto): (Vec<_>, Vec<_>) = known.into_iter().partition(|(at, _)| *at > newest);
    let mut gone = Vec::new();
    for side in [later, upto] {
        let mut days = BTreeSet::new();
        let (of_a_day, others): (Vec<_>, Vec<_>) = side
            .into_iter()
            .partition(|(at, _)| days.len() < keep && days.insert(day(*at)));
        gone.extend(others.into_iter().skip(keep - of_a_day.len()));
    }
    gone.into_iter()
        .map(|(_, name)| name.to_string())
        .filter(|name| name != made)
        .rev()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, Utc};

    fn name(stamp: &str) -> String {
        format!("rmail-{stamp}.tar.zst")
    }

    /// Make one after the other, as `rotate` does, and say what is there then.
    fn after(mut there: Vec<String>, stamps: &[&str], keep: usize) -> Vec<String> {
        for stamp in stamps {
            let made = name(stamp);
            there.push(made.clone());
            let gone = surplus_in(&Utc, &there, &made, keep);
            assert!(!gone.contains(&made));
            there.retain(|one| !gone.contains(one));
        }
        there.sort();
        there
    }

    fn nights(days: std::ops::RangeInclusive<u32>) -> Vec<String> {
        days.map(|day| name(&format!("202601{day:02}-031500")))
            .collect()
    }

    #[test]
    fn many_in_a_day_leave_the_other_days_alone() {
        let pressed: Vec<String> = (0..7)
            .map(|second| format!("20260110-14000{second}"))
            .collect();
        let pressed: Vec<&str> = pressed.iter().map(String::as_str).collect();
        let mut expected = nights(4..=9);
        expected.push(name("20260110-140006"));
        assert_eq!(after(nights(3..=9), &pressed, 7), expected);
        // And if that goes on for days, it is still seven days.
        let more = ["20260111-031500", "20260111-120000", "20260111-120001"];
        let there = after(expected, &more, 7);
        assert_eq!(there[0], name("20260105-031500"));
        assert_eq!(there.last().unwrap(), &name("20260111-120001"));
        assert_eq!(there.len(), 7);
    }

    #[test]
    fn there_are_as_many_as_asked_for_when_there_were() {
        // Off for months: the days without one do not count.
        let there = after(nights(3..=9), &["20260601-031500"], 7);
        assert_eq!(there.len(), 7);
        assert_eq!(there[0], name("20260104-031500"));
        // Every hour, as somebody's own timer may do it: nothing goes all at
        // once, and the days take the place of the hours by and by.
        let hours: Vec<String> = (0..24)
            .map(|hour| name(&format!("20260101-{hour:02}0000")))
            .collect();
        let there = after(hours.clone(), &["20260102-000000"], 24);
        assert_eq!(there.len(), 24);
        assert_eq!(there[0], hours[1]);
        let there = after(there, &["20260103-000000"], 24);
        assert!(there.contains(&hours[23]) && !there.contains(&hours[1]));
        assert_eq!(after(nights(3..=9), &["20260110-031500"], 1).len(), 1);
        assert_eq!(after(nights(3..=9), &["20260110-031500"], 0).len(), 8);
        assert_eq!(after(nights(3..=5), &["20260110-031500"], 7).len(), 4);
    }

    #[test]
    fn a_wrong_clock_costs_no_backup() {
        // It was ahead once.
        let mut there = nights(3..=9);
        there.push(name("20400101-031500"));
        let there = after(there, &["20260110-031500"], 7);
        assert_eq!(there.len(), 8);
        assert!(there.contains(&name("20400101-031500")));
        assert!(there.contains(&name("20260104-031500")));
        // It is behind now, for weeks: all that is there is from the future.
        let stamps: Vec<String> = (1..=20)
            .map(|day| format!("200001{day:02}-031500"))
            .collect();
        let stamps: Vec<&str> = stamps.iter().map(String::as_str).collect();
        let there = after(nights(3..=9), &stamps, 7);
        assert!(nights(3..=9).iter().all(|one| there.contains(one)));
        assert_eq!(there.len(), 14);
        // Once it is right again, the wrong ones go first.
        let there = after(there, &["20260110-031500"], 7);
        assert_eq!(there.len(), 7);
        assert_eq!(there[0], name("20260104-031500"));
    }

    #[test]
    fn the_nights_are_those_of_the_place() {
        // 03:15 in Tehran is a quarter to midnight in UTC, give or take.
        let zone = FixedOffset::east_opt(12_600).unwrap();
        let names = [
            name("20260101-234500"),
            name("20260103-000400"),
            name("20260103-234600"),
        ];
        assert_eq!(
            surplus_in(&zone, &names, &names[2], 3),
            Vec::<String>::new()
        );
        assert_eq!(surplus_in(&zone, &names, &names[2], 2), names[..1]);
    }

    #[test]
    fn what_has_another_name_is_left_alone() {
        let others = [
            "rmail-before-the-upgrade.tar.zst",
            "rmail-20250101.tar.zst",
            "rmail-20250101-0315.tar.zst",
            "rmail-20251301-031500.tar.zst",
            "rmail-+2025101-031500.tar.zst",
            "rmail-20250101-031500-copy.tar.zst",
            "rmail-20250101-031500.partial",
            "",
        ];
        let mut there = nights(3..=9);
        there.extend(others.map(String::from));
        let made = name("20260110-031500");
        assert_eq!(surplus_in(&Utc, &there, &made, 1), nights(3..=9));
        // Nor is anything deleted for one of them.
        assert!(surplus_in(&Utc, &there, others[0], 1).is_empty());
    }
}
