//! Calendar items over ActiveSync (MS-ASCAL) and the iCalendar events they
//! stand for.
//!
//! - Times go out in UTC with the rules of the event's time zone, in which
//!   phones read the repeat (its weekdays, the time of day after the clocks
//!   change). All-day events are midnights in UTC with UTC's rules.
//! - ActiveSync cannot say everything iCalendar can: a repeat on the 1st
//!   and the 15th, extra dates, several alarms, an alarm after the start.
//!   Such an event is sent as near as possible without showing occurrences
//!   that do not exist, and what comes back is compared with what was
//!   sent: only what the user changed on the phone is written.
//! - An exception the phone does not mention stays as it is (MS-ASCMD
//!   2.2.3.24). When the phone moves a series, the exceptions move with it
//!   or, where the new pattern has no such occurrence, go, as on Exchange.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone};
use chrono_tz::Tz;
use rmail_common::dav::store::{Collection, Object, PutError};
use rmail_common::dav::text::{self, Component, Property};
use rmail_common::dav::{itip, recur};
use rusqlite::Connection;

use super::commands::Account;
use super::pim::{compact, parse_time, session};
use super::wbxml::Element;
use super::zone::{self, Rules};
use crate::api::events::{self, EventFields};
use crate::dav::schedule::{self, Notify};

/// The most exceptions of one series, sent or taken (MS-ASCAL 2.2.2.21).
const MAX_EXCEPTIONS: usize = 256;
/// The largest interval and count MS-ASCAL has.
const MAX_REPEAT: u32 = 999;
/// The earliest an alarm may ring: a year before.
const MAX_REMINDER: u32 = 366 * 24 * 60;
const DAY: i64 = 86_400;
/// ActiveSync 14.1, as in the protocol version byte.
const VERSION_14_1: u8 = 141;

// ---------------------------------------------------------------------------
// Repeats

/// When a series repeats, in the terms ActiveSync has. Weekdays are a mask
/// with Sunday as 1; week 5 is the last of the month.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Repeat {
    interval: u32,
    pattern: Pattern,
    end: End,
    /// The first day of the week (0 is Sunday), when it is known. It only
    /// matters to a weekly repeat that skips weeks.
    week_start: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pattern {
    Daily,
    Weekly { days: u32 },
    Monthly { day: u32 },
    MonthlyNth { week: u32, days: u32 },
    Yearly { month: u32, day: u32 },
    YearlyNth { month: u32, week: u32, days: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Never,
    Count(u32),
    /// The last day an occurrence may start on, in the event's zone.
    Until(NaiveDate),
}

/// When an event starts, on the clock of its zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Start {
    at: i64,
    local: NaiveDateTime,
    tz: Tz,
    all_day: bool,
}

impl Start {
    fn new(at: i64, tz: Tz, all_day: bool) -> Option<Start> {
        let tz = if all_day { Tz::UTC } else { tz };
        let local = DateTime::from_timestamp(at, 0)?
            .with_timezone(&tz)
            .naive_local();
        Some(Start {
            at,
            local,
            tz,
            all_day,
        })
    }

    /// The event's start time on another day.
    fn on(&self, date: NaiveDate) -> i64 {
        instant(self.tz, date.and_time(self.local.time()))
    }

    /// The last day a series ending at `until` may start an occurrence on.
    fn last_day(&self, until: i64) -> Option<NaiveDate> {
        let local = DateTime::from_timestamp(until, 0)?
            .with_timezone(&self.tz)
            .naive_local();
        if local.time() >= self.local.time() {
            Some(local.date())
        } else {
            local.date().pred_opt()
        }
    }

    /// The UNTIL of a series that ends on `date`, in the form of its start.
    fn until(&self, date: NaiveDate) -> String {
        if self.all_day {
            date.format("%Y%m%d").to_string()
        } else {
            compact(self.on(date))
        }
    }

    fn weekday(&self) -> u32 {
        self.local.weekday().num_days_from_sunday()
    }
}

/// Local time as an instant; one that the clocks skip counts from an hour
/// on, as in `recur`.
fn instant(tz: Tz, local: NaiveDateTime) -> i64 {
    tz.from_local_datetime(&local)
        .earliest()
        .or_else(|| {
            tz.from_local_datetime(&(local + chrono::Duration::hours(1)))
                .earliest()
        })
        .map_or_else(|| local.and_utc().timestamp(), |time| time.timestamp())
}

const ALL_DAYS: u32 = 127;
const WEEKDAYS: u32 = 62;

impl Repeat {
    /// The repeat of an event, as near as ActiveSync goes: of several days
    /// of the month (or months of the year) the first occurrence's. `None`
    /// when nothing near holds only occurrences that exist.
    fn of(event: &Component, start: &Start) -> Option<Repeat> {
        let rule = event.property("RRULE")?.value.to_ascii_uppercase();
        let mut parts: BTreeMap<&str, &str> = BTreeMap::new();
        for part in rule.split(';').filter(|part| !part.trim().is_empty()) {
            let (key, value) = part.split_once('=')?;
            parts.insert(key.trim(), value.trim());
        }
        let mut take = |key: &str| parts.remove(key);
        let freq = take("FREQ")?;
        let interval: u32 = take("INTERVAL").map_or(Some(1), |i| i.parse().ok())?;
        if !(1..=MAX_REPEAT).contains(&interval) {
            return None;
        }
        let count = take("COUNT");
        let until = take("UNTIL");
        let week_start = take("WKST").map_or(Some(1), zone::weekday_number);
        let numbers = |list: &str| -> Option<Vec<i32>> {
            list.split(',').map(|n| n.trim().parse().ok()).collect()
        };
        let by_month = take("BYMONTH").map_or(Some(Vec::new()), numbers)?;
        let by_day_of_month = take("BYMONTHDAY").map_or(Some(Vec::new()), numbers)?;
        let position = take("BYSETPOS").map_or(Some(Vec::new()), numbers)?;
        let by_day: Vec<(i32, u32)> = match take("BYDAY") {
            Some(days) => days.split(',').map(ordinal_day).collect::<Option<_>>()?,
            None => Vec::new(),
        };
        // BYHOUR, BYWEEKNO, BYYEARDAY and the like.
        if !parts.is_empty() {
            return None;
        }
        // Whether the pattern leaves some of the rule's occurrences out.
        let mut nearest = false;
        let plain_days = || {
            by_day
                .iter()
                .all(|(nth, _)| *nth == 0)
                .then(|| by_day.iter().fold(0, |mask, (_, day)| mask | 1 << day))
        };
        // The one day of the month: the rule's, else the start's.
        let day_of_month = |nearest: &mut bool| match by_day_of_month[..] {
            [] => Some(start.local.day() as i32),
            [day] => Some(day),
            _ => {
                *nearest = true;
                by_day_of_month
                    .iter()
                    .copied()
                    .find(|day| *day == start.local.day() as i32)
            }
        };
        // The one weekday of the month: (week, days).
        let nth_day = |nearest: &mut bool| -> Option<(u32, u32)> {
            let week = |nth: i32| match nth {
                1..=4 => Some(nth as u32),
                -1 => Some(5),
                _ => None,
            };
            match (&by_day[..], &position[..]) {
                ([(nth, day)], []) => Some((week(*nth)?, 1 << day)),
                (_, []) => {
                    *nearest = true;
                    by_day
                        .iter()
                        .find(|(nth, day)| {
                            *day == start.weekday()
                                && *nth == (start.local.day() as i32 - 1) / 7 + 1
                        })
                        .and_then(|(nth, day)| Some((week(*nth)?, 1 << day)))
                }
                (_, [nth]) => {
                    let days = plain_days()?;
                    let known = matches!(days, ALL_DAYS | WEEKDAYS | 65) || days.count_ones() == 1;
                    known.then_some((week(*nth)?, days))
                }
                _ => None,
            }
        };
        let last_day_or = |day: i32| match day {
            1..=31 => Some(Ok(day as u32)),
            -1 => Some(Err((5, ALL_DAYS))),
            _ => None,
        };
        let pattern = match freq {
            "DAILY" | "WEEKLY" if !by_month.is_empty() || !position.is_empty() => return None,
            "DAILY" | "WEEKLY" if !by_day_of_month.is_empty() => return None,
            "DAILY" if by_day.is_empty() => Pattern::Daily,
            // Every day that is one of these weekdays is weekly on them.
            "DAILY" if interval != 1 => return None,
            "DAILY" => Pattern::Weekly {
                days: plain_days()?,
            },
            "WEEKLY" if by_day.is_empty() => Pattern::Weekly {
                days: 1 << start.weekday(),
            },
            "WEEKLY" => Pattern::Weekly {
                days: plain_days()?,
            },
            "MONTHLY" if !by_month.is_empty() => return None,
            "MONTHLY" if by_day.is_empty() && position.is_empty() => {
                match last_day_or(day_of_month(&mut nearest)?)? {
                    Ok(day) => Pattern::Monthly { day },
                    Err((week, days)) => Pattern::MonthlyNth { week, days },
                }
            }
            "MONTHLY" if by_day_of_month.is_empty() => {
                let (week, days) = nth_day(&mut nearest)?;
                Pattern::MonthlyNth { week, days }
            }
            "YEARLY" => {
                let month = match by_month[..] {
                    [] if by_day.is_empty() && by_day_of_month.is_empty() => {
                        start.local.month() as i32
                    }
                    [month] => month,
                    [] => return None,
                    _ => {
                        nearest = true;
                        by_month
                            .iter()
                            .copied()
                            .find(|month| *month == start.local.month() as i32)?
                    }
                };
                let month = u32::try_from(month).ok().filter(|m| (1..=12).contains(m))?;
                if by_day.is_empty() && position.is_empty() {
                    match last_day_or(day_of_month(&mut nearest)?)? {
                        Ok(day) => Pattern::Yearly { month, day },
                        Err((week, days)) => Pattern::YearlyNth { month, week, days },
                    }
                } else if by_day_of_month.is_empty() {
                    let (week, days) = nth_day(&mut nearest)?;
                    Pattern::YearlyNth { month, week, days }
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let end = match (count, until) {
            (Some(count), _) => match count.parse::<u32>().ok()? {
                count if count <= MAX_REPEAT && !nearest => End::Count(count.max(1)),
                // Counted out to its last occurrence instead.
                count => last_occurrence(event, start.at, count)
                    .and_then(|last| start.last_day(last))
                    .map_or(End::Never, End::Until),
            },
            (None, Some(until)) => {
                let mut property = Property::new("UNTIL", until);
                if until.len() == 8 {
                    End::Until(NaiveDate::parse_from_str(until, "%Y%m%d").ok()?)
                } else {
                    property.set_param("TZID", Some(start.tz.name()));
                    End::Until(start.last_day(recur::instant(&property)?)?)
                }
            }
            (None, None) => End::Never,
        };
        Some(Repeat {
            interval,
            pattern,
            end,
            week_start,
        })
    }

    /// The Recurrence element. `version` 14.0 has no first day of the week.
    fn element(&self, start: &Start, version: u8) -> Element {
        let mut out = Element::new("Calendar:Recurrence");
        let mut put = |tag: &str, value: u32| out.push(Element::text(tag, value.to_string()));
        let kind = match self.pattern {
            Pattern::Daily => 0,
            Pattern::Weekly { .. } => 1,
            Pattern::Monthly { .. } => 2,
            Pattern::MonthlyNth { .. } => 3,
            Pattern::Yearly { .. } => 5,
            Pattern::YearlyNth { .. } => 6,
        };
        put("Calendar:Type", kind);
        put("Calendar:Interval", self.interval);
        match self.pattern {
            Pattern::Daily => {}
            Pattern::Weekly { days } => put("Calendar:DayOfWeek", days),
            Pattern::Monthly { day } => put("Calendar:DayOfMonth", day),
            Pattern::MonthlyNth { week, days } => {
                put("Calendar:WeekOfMonth", week);
                put("Calendar:DayOfWeek", days);
            }
            Pattern::Yearly { month, day } => {
                put("Calendar:DayOfMonth", day);
                put("Calendar:MonthOfYear", month);
            }
            Pattern::YearlyNth { month, week, days } => {
                put("Calendar:WeekOfMonth", week);
                put("Calendar:DayOfWeek", days);
                put("Calendar:MonthOfYear", month);
            }
        }
        match self.end {
            End::Never => {}
            End::Count(count) => put("Calendar:Occurrences", count),
            End::Until(date) => out.push(Element::text("Calendar:Until", compact(start.on(date)))),
        }
        if version >= VERSION_14_1
            && self.interval > 1
            && matches!(self.pattern, Pattern::Weekly { .. })
            && let Some(first) = self.week_start
        {
            out.push(Element::text("Calendar:FirstDayOfWeek", first.to_string()));
        }
        out
    }

    /// The repeat a device sent, or `None` when it makes no sense or
    /// follows a calendar without Gregorian months.
    fn read(rule: &Element, start: &Start, device: &DeviceDays) -> Option<Repeat> {
        let number = |tag: &str, range: std::ops::RangeInclusive<u32>| match rule.value(tag) {
            None => Some(None),
            Some(value) if value.trim().is_empty() => Some(None),
            Some(value) => {
                let value = value.trim().parse().ok()?;
                range.contains(&value).then_some(Some(value))
            }
        };
        if !matches!(
            number("Calendar:CalendarType", 0..=255)?.unwrap_or(0),
            0..=5 | 7 | 9..=12
        ) {
            return None;
        }
        // Some devices write 0 for every one (MS-ASCAL 2.2.2.27).
        let interval = number("Calendar:Interval", 0..=MAX_REPEAT)?
            .unwrap_or(1)
            .max(1);
        let days = number("Calendar:DayOfWeek", 1..=ALL_DAYS)?;
        let week = number("Calendar:WeekOfMonth", 1..=5)?;
        let day = number("Calendar:DayOfMonth", 1..=31)?.unwrap_or(start.local.day());
        let month = number("Calendar:MonthOfYear", 1..=12)?.unwrap_or(start.local.month());
        let own_day = 1 << start.weekday();
        let own_week = ((start.local.day() - 1) / 7 + 1).min(5);
        let pattern = match number("Calendar:Type", 0..=6)?? {
            0 => match days {
                None => Pattern::Daily,
                Some(days) => Pattern::Weekly { days },
            },
            1 => Pattern::Weekly {
                days: days.unwrap_or(own_day),
            },
            2 => Pattern::Monthly { day },
            3 => Pattern::MonthlyNth {
                week: week.unwrap_or(own_week),
                days: days.unwrap_or(own_day),
            },
            5 => Pattern::Yearly { month, day },
            6 => Pattern::YearlyNth {
                month,
                week: week.unwrap_or(own_week),
                days: days.unwrap_or(own_day),
            },
            _ => return None,
        };
        let end = if let Some(count) = number("Calendar:Occurrences", 1..=MAX_REPEAT)? {
            End::Count(count)
        } else if let Some(until) = rule
            .value("Calendar:Until")
            .filter(|until| !until.trim().is_empty())
        {
            let until = parse_time(&until)?;
            let time = DateTime::from_timestamp(until, 0)?.naive_utc();
            // Phones let their user pick a last day. Android writes that day
            // as a midnight in UTC, others as a time on it in their zone.
            let same_time = DateTime::from_timestamp(until, 0)?
                .with_timezone(&start.tz)
                .time()
                == start.local.time();
            End::Until(if start.all_day {
                device.date(until)?
            } else if time.time() == NaiveTime::MIN && !same_time {
                time.date()
            } else {
                DateTime::from_timestamp(until, 0)?
                    .with_timezone(&start.tz)
                    .date_naive()
            })
        } else {
            End::Never
        };
        Some(Repeat {
            interval,
            pattern,
            end,
            week_start: number("Calendar:FirstDayOfWeek", 0..=6)?,
        })
    }

    /// Whether a device's repeat is the one it was sent. A device that
    /// leaves the first day of the week out has not changed it.
    fn same(&self, other: &Repeat) -> bool {
        (self.interval, self.pattern, self.end) == (other.interval, other.pattern, other.end)
            && (self.week_start.is_none()
                || other.week_start.is_none()
                || self.week_start == other.week_start)
    }

    /// The RRULE. Parts the start already says are left out, which is how
    /// webmail knows the repeats it can offer.
    fn rule(&self, start: &Start) -> String {
        let mut out = String::new();
        let names = |days: u32| {
            ["SU", "MO", "TU", "WE", "TH", "FR", "SA"]
                .iter()
                .enumerate()
                .filter(|(bit, _)| days & 1 << bit != 0)
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
        };
        let nth = |week: u32, days: u32| {
            let week = if week == 5 { -1 } else { week as i32 };
            match days {
                ALL_DAYS => format!(";BYMONTHDAY={week}"),
                days if days.count_ones() == 1 => format!(";BYDAY={week}{}", names(days)[0]),
                days => format!(";BYDAY={};BYSETPOS={week}", names(days).join(",")),
            }
        };
        let (freq, by) = match self.pattern {
            Pattern::Daily => ("DAILY", String::new()),
            Pattern::Weekly { days } if days == 1 << start.weekday() => ("WEEKLY", String::new()),
            Pattern::Weekly { days } => ("WEEKLY", format!(";BYDAY={}", names(days).join(","))),
            Pattern::Monthly { day } if day == start.local.day() => ("MONTHLY", String::new()),
            Pattern::Monthly { day } => ("MONTHLY", format!(";BYMONTHDAY={day}")),
            Pattern::MonthlyNth { week, days } => ("MONTHLY", nth(week, days)),
            Pattern::Yearly { month, day }
                if (month, day) == (start.local.month(), start.local.day()) =>
            {
                ("YEARLY", String::new())
            }
            Pattern::Yearly { month, day } => {
                ("YEARLY", format!(";BYMONTH={month};BYMONTHDAY={day}"))
            }
            Pattern::YearlyNth { month, week, days } => {
                ("YEARLY", format!(";BYMONTH={month}{}", nth(week, days)))
            }
        };
        out.push_str("FREQ=");
        out.push_str(freq);
        if self.interval > 1 {
            out.push_str(&format!(";INTERVAL={}", self.interval));
        }
        out.push_str(&by);
        match self.end {
            End::Never => {}
            End::Count(count) => out.push_str(&format!(";COUNT={count}")),
            End::Until(date) => out.push_str(&format!(";UNTIL={}", start.until(date))),
        }
        if self.interval > 1
            && matches!(self.pattern, Pattern::Weekly { .. })
            && let Some(first) = self.week_start.filter(|first| *first != 1)
        {
            out.push_str(&format!(";WKST={}", names(1 << first)[0]));
        }
        out
    }
}

/// `2TU` or `-1FR` as (which, weekday); a plain weekday is (0, weekday).
fn ordinal_day(day: &str) -> Option<(i32, u32)> {
    let day = day.trim();
    let split = day.len().checked_sub(2)?;
    let weekday = zone::weekday_number(day.get(split..)?)?;
    let nth = match day.get(..split)? {
        "" => 0,
        nth => nth.parse().ok().filter(|nth| *nth != 0)?,
    };
    Some((nth, weekday))
}

/// The nearest UTC midnight.
fn nearest_midnight(at: i64) -> Option<i64> {
    Some(at.checked_add(DAY / 2)?.div_euclid(DAY) * DAY)
}

/// What a device means by the times of all-day events, which are on the
/// clock of its zone.
struct DeviceDays {
    offsets: Vec<i64>,
    rules: Option<Rules>,
}

impl DeviceDays {
    /// From the time zone an event was sent with.
    fn of(blob: &str) -> DeviceDays {
        DeviceDays {
            offsets: zone::offsets(blob),
            rules: Rules::from_blob(blob),
        }
    }

    /// The date (as a UTC midnight) of `at`, one of the device's midnights
    /// in standard or daylight time.
    fn exact(&self, at: i64) -> Option<i64> {
        self.offsets
            .iter()
            .filter_map(|offset| at.checked_add(*offset))
            .find(|local| local.rem_euclid(DAY) == 0)
    }

    /// The date an event starts or ends on, else the nearest one.
    fn midnight(&self, at: i64) -> Option<i64> {
        self.exact(at).or_else(|| nearest_midnight(at))
    }

    /// The date `at` is on, at whatever time of that day: a midnight in UTC,
    /// as the server and some devices write dates, or a time in the
    /// device's zone.
    fn date(&self, at: i64) -> Option<NaiveDate> {
        let day = if at.rem_euclid(DAY) == 0 {
            at
        } else if let Some(day) = self.exact(at) {
            day
        } else if let Some(rules) = &self.rules {
            at.checked_add(i64::from(rules.offset(at)))?
        } else {
            nearest_midnight(at)?
        };
        Some(DateTime::from_timestamp(day, 0)?.date_naive())
    }
}

/// The start of the last of `count` occurrences, when they can be counted.
fn last_occurrence(event: &Component, start: i64, count: u32) -> Option<i64> {
    let mut counted = event.clone();
    counted.properties.retain(|p| p.name != "RDATE");
    // Some 4000 years on.
    let starts = starts_of(&counted, start, start.saturating_add(1 << 37));
    (starts.len() <= count as usize && starts.len() < recur::MAX_OCCURRENCES as usize)
        .then(|| starts.last().copied())
        .flatten()
}

/// The occurrences the series has by its rule and extra dates, deleted
/// ones included.
fn starts_of(master: &Component, from: i64, until: i64) -> Vec<i64> {
    let mut series = master.clone();
    series
        .properties
        .retain(|p| !matches!(p.name.as_str(), "EXDATE" | "RECURRENCE-ID"));
    let mut alone = Component::new("VCALENDAR");
    alone.components.push(series);
    recur::occurrences(&alone, from, until)
        .into_iter()
        .map(|occurrence| occurrence.start)
        .collect()
}

// ---------------------------------------------------------------------------
// What else an event says

/// Every date in a property that may list several (EXDATE).
fn dates(property: &Property) -> Vec<(String, i64)> {
    property
        .value
        .split(',')
        .filter_map(|value| {
            let one = Property {
                value: value.trim().to_string(),
                ..property.clone()
            };
            Some((one.value.clone(), recur::instant(&one)?))
        })
        .collect()
}

fn zone_of(event: &Component) -> Tz {
    event
        .property("DTSTART")
        .and_then(|start| start.param("TZID"))
        .and_then(|tzid| tzid.trim().trim_start_matches('/').parse().ok())
        .unwrap_or(Tz::UTC)
}

fn start_of(event: &Component) -> Option<Start> {
    let property = event.property("DTSTART")?;
    Start::new(
        recur::instant(property)?,
        zone_of(event),
        events::is_date(property),
    )
}

fn span(event: &Component) -> Option<(i64, i64, bool)> {
    let mut alone = Component::new("VCALENDAR");
    alone.components.push(event.clone());
    let fields = events::fields_of(&alone, None)?;
    Some((fields.start, fields.end, fields.all_day))
}

/// The alarm a device is sent: which of the event's alarms, and how many
/// minutes before the start it rings. ActiveSync has one, before the start;
/// alarms by mail, at the end or after the start stay on the server.
fn reminder(event: &Component) -> Option<(usize, u32)> {
    let start = event.property("DTSTART").and_then(recur::instant)?;
    let repeats = event.property("RRULE").is_some();
    event
        .components
        .iter()
        .enumerate()
        .filter(|(_, alarm)| alarm.name == "VALARM")
        .filter(|(_, alarm)| {
            alarm.property("ACTION").is_some_and(|action| {
                ["DISPLAY", "AUDIO"]
                    .iter()
                    .any(|kind| action.value.trim().eq_ignore_ascii_case(kind))
            })
        })
        .find_map(|(index, alarm)| {
            let trigger = alarm.property("TRIGGER")?;
            let before = match trigger.param("VALUE") {
                Some(value) if value.eq_ignore_ascii_case("DATE-TIME") => {
                    if repeats {
                        return None;
                    }
                    start.checked_sub(recur::instant(trigger)?)?
                }
                _ => {
                    if trigger
                        .param("RELATED")
                        .is_some_and(|related| related.eq_ignore_ascii_case("END"))
                    {
                        return None;
                    }
                    text::parse_duration(&trigger.value)?.checked_neg()?
                }
            };
            let minutes = u32::try_from(before.div_euclid(60)).ok()?;
            (minutes <= MAX_REMINDER).then_some((index, minutes))
        })
}

fn set_reminder(event: &mut Component, wanted: Option<u32>) {
    let known = reminder(event);
    if known.map(|(_, minutes)| minutes) == wanted {
        return;
    }
    let Some(minutes) = wanted else {
        if let Some((index, _)) = known {
            event.components.remove(index);
        }
        return;
    };
    let trigger = Property::new("TRIGGER", &format!("-PT{minutes}M"));
    if let Some((index, _)) = known {
        let alarm = &mut event.components[index];
        alarm.properties.retain(|p| {
            // An alarm that was dismissed rings again at its new time.
            !matches!(p.name.as_str(), "TRIGGER" | "ACKNOWLEDGED")
        });
        alarm.properties.push(trigger);
        return;
    }
    let mut alarm = Component::new("VALARM");
    alarm.set_property("ACTION", "DISPLAY");
    alarm.set_property("DESCRIPTION", "Reminder");
    alarm.properties.push(trigger);
    event.components.push(alarm);
}

/// The BusyStatus: free, tentative, busy or out of office. iCalendar only
/// has free and busy; Outlook's own property says the rest.
fn busy_status(event: &Component) -> u32 {
    if events::text_of(event, "TRANSP").eq_ignore_ascii_case("TRANSPARENT") {
        return 0;
    }
    match events::text_of(event, "X-MICROSOFT-CDO-BUSYSTATUS")
        .to_ascii_uppercase()
        .as_str()
    {
        "TENTATIVE" => 1,
        "OOF" => 3,
        _ if events::text_of(event, "STATUS").eq_ignore_ascii_case("TENTATIVE") => 1,
        _ => 2,
    }
}

fn set_busy_status(event: &mut Component, status: u32) {
    if busy_status(event) == status {
        return;
    }
    let (transparency, own) = match status {
        0 => ("TRANSPARENT", "FREE"),
        1 => ("OPAQUE", "TENTATIVE"),
        3 => ("OPAQUE", "OOF"),
        _ => ("OPAQUE", "BUSY"),
    };
    event.set_property("TRANSP", transparency);
    event.set_property("X-MICROSOFT-CDO-BUSYSTATUS", own);
}

/// The Sensitivity: normal, private or confidential.
fn sensitivity(event: &Component) -> u32 {
    match events::text_of(event, "CLASS")
        .to_ascii_uppercase()
        .as_str()
    {
        "" | "PUBLIC" => 0,
        "CONFIDENTIAL" => 3,
        // An unknown class is to be treated as private (RFC 5545 3.8.1.3).
        _ => 2,
    }
}

fn set_sensitivity(event: &mut Component, wanted: u32) {
    if sensitivity(event) == wanted {
        return;
    }
    match wanted {
        0 => event.properties.retain(|p| p.name != "CLASS"),
        3 => event.set_property("CLASS", "CONFIDENTIAL"),
        // iCalendar does not tell personal from private.
        _ => event.set_property("CLASS", "PRIVATE"),
    }
}

fn is_cancelled(event: &Component) -> bool {
    events::text_of(event, "STATUS").eq_ignore_ascii_case("CANCELLED")
}

fn attendee_status(status: &str) -> &'static str {
    match status {
        "accepted" => "3",
        "tentative" => "2",
        "declined" => "4",
        "needs-action" => "5",
        _ => "0",
    }
}

// ---------------------------------------------------------------------------
// To the device

fn body(description: &str) -> Element {
    let text = description.replace('\n', "\r\n");
    Element::new("AirSyncBase:Body")
        .with(Element::text("AirSyncBase:Type", "1"))
        .with(Element::text(
            "AirSyncBase:EstimatedDataSize",
            text.len().to_string(),
        ))
        .with(Element::text("AirSyncBase:Data", text))
}

fn attendee_list(attendees: &[events::Attendee]) -> Element {
    let mut list = Element::new("Calendar:Attendees");
    for attendee in attendees {
        list.push(
            Element::new("Calendar:Attendee")
                .with(Element::text("Calendar:Email", attendee.address.clone()))
                .with(Element::text(
                    "Calendar:Name",
                    if attendee.name.is_empty() {
                        attendee.address.clone()
                    } else {
                        attendee.name.clone()
                    },
                ))
                .with(Element::text(
                    "Calendar:AttendeeStatus",
                    attendee_status(&attendee.status),
                ))
                .with(Element::text("Calendar:AttendeeType", "1")),
        );
    }
    list
}

/// The TimeZone blob for an event that starts at `start` in `tz`.
pub(super) fn time_zone(tz: Tz, start: i64, all_day: bool) -> String {
    if all_day || tz == Tz::UTC {
        return Rules::UTC.blob();
    }
    Rules::of(tz, start, zone::this_year()).blob()
}

/// The zone of an event's start, once `zone::name_zones` has run.
pub(super) fn event_zone(calendar: &Component) -> Tz {
    events::master(calendar).map_or(Tz::UTC, zone_of)
}

/// What the occurrence `event`, starting at `at` by the series, has
/// otherwise than the series.
fn exception(at: i64, event: &Component, master: &Component) -> Option<Element> {
    let (start, end, all_day) = span(event)?;
    let mut out = Element::new("Calendar:Exception")
        .with(Element::text("Calendar:ExceptionStartTime", compact(at)))
        .with(Element::text("Calendar:StartTime", compact(start)))
        .with(Element::text("Calendar:EndTime", compact(end)))
        .with(Element::text(
            "Calendar:Subject",
            events::text_of(event, "SUMMARY"),
        ));
    if span(master).is_some_and(|(.., series)| series != all_day) {
        out.push(Element::text(
            "Calendar:AllDayEvent",
            if all_day { "1" } else { "0" },
        ));
    }
    let differs = |name: &str| {
        let own = events::text_of(event, name);
        (own != events::text_of(master, name)).then_some(own)
    };
    if let Some(location) = differs("LOCATION") {
        out.push(Element::text("Calendar:Location", location));
    }
    if let Some(description) = differs("DESCRIPTION") {
        out.push(body(&description));
    }
    let minutes = |event: &Component| reminder(event).map(|(_, minutes)| minutes);
    if minutes(event) != minutes(master) {
        out.push(match minutes(event) {
            Some(minutes) => Element::text("Calendar:Reminder", minutes.to_string()),
            None => Element::new("Calendar:Reminder"),
        });
    }
    if busy_status(event) != busy_status(master) {
        out.push(Element::text(
            "Calendar:BusyStatus",
            busy_status(event).to_string(),
        ));
    }
    if sensitivity(event) != sensitivity(master) {
        out.push(Element::text(
            "Calendar:Sensitivity",
            sensitivity(event).to_string(),
        ));
    }
    let attendees = events::attendees_of(event);
    if attendees != events::attendees_of(master) && !attendees.is_empty() {
        out.push(attendee_list(&attendees));
    }
    Some(out)
}

/// The deleted and changed occurrences of a series, the newest ones when
/// there are too many.
fn exceptions(calendar: &Component, master: &Component) -> Option<Element> {
    let deleted = |at: i64| {
        Element::new("Calendar:Exception")
            .with(Element::text("Calendar:Deleted", "1"))
            .with(Element::text("Calendar:ExceptionStartTime", compact(at)))
    };
    let mut found: BTreeMap<i64, Element> = master
        .properties_named("EXDATE")
        .flat_map(dates)
        .map(|(_, at)| (at, deleted(at)))
        .collect();
    for event in calendar.components.iter().filter(|c| c.name == "VEVENT") {
        let Some(at) = event.property("RECURRENCE-ID").and_then(recur::instant) else {
            continue;
        };
        let element = if is_cancelled(event) {
            Some(deleted(at))
        } else {
            exception(at, event, master)
        };
        if let Some(element) = element {
            found.insert(at, element);
        }
    }
    let surplus = found.len().saturating_sub(MAX_EXCEPTIONS);
    let mut list = Element::new("Calendar:Exceptions");
    for element in found.into_values().skip(surplus) {
        list.push(element);
    }
    (!list.children.is_empty()).then_some(list)
}

pub(super) fn event_data(
    tag: &str,
    object: &Object,
    me: &[String],
    version: u8,
) -> anyhow::Result<Element> {
    let mut calendar = text::parse(&object.data).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    zone::name_zones(&mut calendar);
    let master = events::master(&calendar).ok_or_else(|| anyhow::anyhow!("no event"))?;
    let organizer = itip::organizer(&calendar);
    let fields = events::fields_of(&calendar, organizer.as_deref())
        .ok_or_else(|| anyhow::anyhow!("no event"))?;
    let attendees = events::attendees_of(master);
    let mine = |address: &str| me.iter().any(|m| m.eq_ignore_ascii_case(address));
    let mut data = Element::new(tag)
        .with(Element::text(
            "Calendar:TimeZone",
            time_zone(zone_of(master), fields.start, fields.all_day),
        ))
        .with(Element::text(
            "Calendar:AllDayEvent",
            if fields.all_day { "1" } else { "0" },
        ))
        .with(Element::text("Calendar:DtStamp", compact(object.modified)))
        .with(Element::text("Calendar:StartTime", compact(fields.start)))
        .with(Element::text("Calendar:EndTime", compact(fields.end)))
        .with(Element::text("Calendar:Subject", fields.summary.clone()))
        .with(Element::text(
            "Calendar:UID",
            object.uid.clone().unwrap_or_default(),
        ));
    if !fields.location.is_empty() {
        data.push(Element::text("Calendar:Location", fields.location.clone()));
    }
    if !fields.description.is_empty() {
        data.push(body(&fields.description));
    }
    data.push(Element::text(
        "Calendar:Sensitivity",
        sensitivity(master).to_string(),
    ));
    data.push(Element::text(
        "Calendar:BusyStatus",
        busy_status(master).to_string(),
    ));
    if let Some((_, minutes)) = reminder(master) {
        data.push(Element::text("Calendar:Reminder", minutes.to_string()));
    }
    if attendees.is_empty() {
        data.push(Element::text("Calendar:MeetingStatus", "0"));
    } else {
        let organizing = organizer.as_deref().is_none_or(mine);
        data.push(Element::text(
            "Calendar:MeetingStatus",
            match (organizing, is_cancelled(master)) {
                (true, false) => "1",
                (false, false) => "3",
                (true, true) => "5",
                (false, true) => "7",
            },
        ));
        if let Some(organizer) = &organizer {
            data.push(Element::text("Calendar:OrganizerEmail", organizer.clone()));
            data.push(Element::text("Calendar:OrganizerName", organizer.clone()));
        }
        data.push(attendee_list(&attendees));
        if !organizing && let Some(own) = attendees.iter().find(|a| mine(&a.address)) {
            data.push(Element::text(
                "Calendar:ResponseType",
                attendee_status(&own.status),
            ));
        }
        data.push(Element::text("Calendar:ResponseRequested", "1"));
    }
    if let Some(start) = start_of(master)
        && let Some(repeat) = Repeat::of(master, &start)
    {
        data.push(repeat.element(&start, version));
        if let Some(exceptions) = exceptions(&calendar, master) {
            data.push(exceptions);
        }
    }
    Ok(data)
}

// ---------------------------------------------------------------------------
// From the device

/// A device's version of one occurrence.
#[derive(Debug, Clone, Default)]
struct Occurrence {
    /// When it starts by the series.
    at: i64,
    deleted: bool,
    start: Option<i64>,
    end: Option<i64>,
    all_day: Option<bool>,
    summary: Option<String>,
    location: Option<String>,
    description: Option<String>,
    /// `Some(None)` turns the alarm off.
    reminder: Option<Option<u32>>,
    busy: Option<u32>,
    sensitivity: Option<u32>,
    attendees: Option<Vec<String>>,
}

/// A device's version of an event: what to write, next to the plain fields
/// webmail's editor sets.
#[derive(Debug, Clone)]
struct Incoming {
    fields: EventFields,
    /// The repeat, when it is not the one the device was sent.
    repeat: Option<Option<Repeat>>,
    reminder: Option<u32>,
    busy: Option<u32>,
    sensitivity: Option<u32>,
    occurrences: Vec<Occurrence>,
}

fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

fn description(data: &Element) -> Option<String> {
    Some(
        data.child("AirSyncBase:Body")?
            .value("AirSyncBase:Data")
            .unwrap_or_default()
            .replace("\r\n", "\n"),
    )
}

fn attendees(data: &Element) -> Option<Vec<String>> {
    Some(
        data.child("Calendar:Attendees")?
            .children_named("Calendar:Attendee")
            .filter_map(|a| a.value("Calendar:Email"))
            .map(|address| address.trim().to_string())
            .filter(|address| address.contains('@'))
            .collect(),
    )
}

/// A number up to `max`: outer `None` when it is not one, inner `None`
/// when the element is missing or empty.
fn number(data: &Element, tag: &str, max: u32) -> Option<Option<u32>> {
    match data.value(tag) {
        Some(value) if !value.trim().is_empty() => {
            let value = value.trim().parse().ok()?;
            (value <= max).then_some(Some(value))
        }
        _ => Some(None),
    }
}

/// Read a device's event; `None` when it makes no sense. `previous` is the
/// stored event it replaces.
fn incoming(data: &Element, previous: Option<&Component>, organizer: &str) -> Option<Incoming> {
    let old_master = previous.and_then(events::master);
    let old_fields = previous.and_then(|p| events::fields_of(p, Some(organizer)));
    let old_start = old_master.and_then(start_of);
    let start = parse_time(&data.value("Calendar:StartTime")?)?;
    let end = match data.value("Calendar:EndTime") {
        Some(end) => parse_time(&end)?,
        None => start.checked_add(3600)?,
    };
    let all_day = data.value("Calendar:AllDayEvent").as_deref() == Some("1");
    let blob = data.value("Calendar:TimeZone").unwrap_or_default();
    let device = DeviceDays::of(&blob);
    let (start, end) = if all_day {
        let start = device.midnight(start)?;
        (start, device.midnight(end)?.max(start.checked_add(DAY)?))
    } else {
        (start, end)
    };
    let old_tz = old_master.map(zone_of);
    let unmoved = old_fields
        .as_ref()
        .is_some_and(|old| (old.start, old.end, old.all_day) == (start, end, all_day));
    let sent = old_master
        .zip(old_start)
        .and_then(|(master, start)| Repeat::of(master, &start));
    let rule = data.child("Calendar:Recurrence");
    let kept = match (rule, &sent, &old_start) {
        (Some(rule), Some(sent), Some(start)) => {
            Repeat::read(rule, start, &device).is_some_and(|new| new.same(sent))
        }
        (None, None, _) => old_master.is_some(),
        _ => false,
    };
    // The device's zone, for what it moved or made: a series has to follow
    // the clocks there. An event that stays where it is keeps its own, as
    // does one that comes back without a zone.
    let device_tz = Rules::from_blob(&blob)
        .filter(|rules| old_tz.is_none() || *rules != Rules::UTC)
        .and_then(|rules| rules.zone(start, zone::this_year(), old_tz))
        .or(old_tz)
        .unwrap_or(Tz::UTC);
    let tz = old_tz.filter(|_| unmoved && kept).unwrap_or(device_tz);
    let start = Start::new(start, tz, all_day)?;
    let repeat = match rule {
        _ if kept => None,
        Some(rule) => Some(Some(Repeat::read(rule, &start, &device)?)),
        None => Some(None),
    };
    let mut occurrences = Vec::new();
    for exception in data
        .child("Calendar:Exceptions")
        .map(|list| list.children_named("Calendar:Exception"))
        .into_iter()
        .flatten()
    {
        if occurrences.len() == MAX_EXCEPTIONS {
            return None;
        }
        let time = |tag: &str| match exception.value(tag) {
            Some(value) if !value.trim().is_empty() => Some(Some(parse_time(&value)?)),
            _ => Some(None),
        };
        let own_all_day = exception
            .value("Calendar:AllDayEvent")
            .map(|value| value == "1");
        let mut one = Occurrence {
            at: time("Calendar:ExceptionStartTime")??,
            deleted: exception.value("Calendar:Deleted").as_deref() == Some("1")
                || matches!(
                    exception.value("Calendar:MeetingStatus").as_deref(),
                    Some("5" | "7")
                ),
            start: time("Calendar:StartTime")?,
            end: time("Calendar:EndTime")?,
            all_day: own_all_day,
            summary: exception.value("Calendar:Subject").map(|s| one_line(&s)),
            location: exception.value("Calendar:Location").map(|s| one_line(&s)),
            description: description(exception),
            reminder: match exception.child("Calendar:Reminder") {
                Some(_) => Some(number(exception, "Calendar:Reminder", MAX_REMINDER)?),
                None => None,
            },
            busy: number(exception, "Calendar:BusyStatus", 3)?,
            sensitivity: number(exception, "Calendar:Sensitivity", 3)?,
            attendees: attendees(exception),
        };
        if all_day {
            one.at = device.midnight(one.at)?;
        }
        let days = own_all_day.unwrap_or(all_day);
        if days {
            one.start = one
                .start
                .map_or(Some(None), |at| device.midnight(at).map(Some))?;
            one.end = one
                .end
                .map_or(Some(None), |at| device.midnight(at).map(Some))?;
            if let (Some(start), Some(end)) = (one.start, one.end) {
                one.end = Some(end.max(start.checked_add(DAY)?));
            }
        }
        // The limits of an event hold for each occurrence.
        let begins = one.start.unwrap_or(one.at);
        events::check(&EventFields {
            summary: one.summary.clone().unwrap_or_default(),
            location: one.location.clone().unwrap_or_default(),
            description: one.description.clone().unwrap_or_default(),
            start: begins,
            end: one.end.unwrap_or(begins),
            all_day: days && one.start.is_some() && one.end.is_some(),
            timezone: String::new(),
            repeat: "custom".to_string(),
            attendees: one.attendees.clone().unwrap_or_default(),
        })
        .ok()?;
        occurrences.push(one);
    }
    let old = old_fields.as_ref();
    let fields = EventFields {
        summary: one_line(&data.value("Calendar:Subject").unwrap_or_default()),
        location: one_line(&data.value("Calendar:Location").unwrap_or_default()),
        // A body that is left out stays as it was (MS-ASCMD 2.2.3.24).
        description: description(data)
            .or_else(|| old.map(|old| old.description.clone()))
            .unwrap_or_default(),
        start: start.at,
        end,
        all_day,
        timezone: if all_day || start.tz == Tz::UTC {
            String::new()
        } else {
            start.tz.name().to_string()
        },
        // The rule is written with the rest of what `edit` sets.
        repeat: "custom".to_string(),
        // Phones often leave attendees out of a change; they stay as they
        // were.
        attendees: attendees(data)
            .or_else(|| old.map(|old| old.attendees.clone()))
            .unwrap_or_default(),
    };
    events::check(&fields).ok()?;
    Some(Incoming {
        fields,
        repeat,
        reminder: number(data, "Calendar:Reminder", MAX_REMINDER)?,
        busy: number(data, "Calendar:BusyStatus", 3)?,
        sensitivity: number(data, "Calendar:Sensitivity", 3)?,
        occurrences,
    })
}

/// What the user of an invited copy may change on their own: the alarm,
/// and how the time shows to others.
fn edit_own(incoming: &Incoming, event: &mut Component) {
    set_reminder(event, incoming.reminder);
    if let Some(busy) = incoming.busy {
        set_busy_status(event, busy);
    }
    if let Some(wanted) = incoming.sensitivity {
        set_sensitivity(event, wanted);
    }
}

/// Write the rest of a device's event over `calendar`, whose master
/// already has the new `fields`; `old` is what it was before.
fn edit(incoming: &Incoming, old: Option<&Component>, calendar: &mut Component) {
    zone::name_zones(calendar);
    let old = old.map(|old| {
        let mut old = old.clone();
        zone::name_zones(&mut old);
        old
    });
    let old_master = old.as_ref().and_then(events::master);
    let was = old_master.and_then(start_of);
    let Some(master) = events::master_mut(calendar) else {
        return;
    };
    let Some(start) = start_of(master) else {
        return;
    };
    match &incoming.repeat {
        None => {
            if let Some(was) = was.filter(|was| *was != start) {
                move_until(master, &was, &start);
            }
        }
        Some(Some(repeat)) => master.set_property("RRULE", &repeat.rule(&start)),
        Some(None) => {
            master
                .properties
                .retain(|p| !matches!(p.name.as_str(), "RRULE" | "RDATE" | "EXDATE" | "EXRULE"));
        }
    }
    edit_own(incoming, master);
    if incoming.repeat == Some(None) {
        calendar
            .components
            .retain(|c| c.property("RECURRENCE-ID").is_none());
        return;
    }
    let master = master.clone();
    if master.property("RRULE").is_none() && master.property("RDATE").is_none() {
        return;
    }
    let placed = match old_master.zip(was) {
        Some((old_master, was)) => follow_series(
            calendar,
            (old_master, &was),
            (&master, &start),
            incoming.repeat.is_some(),
        ),
        None => BTreeMap::new(),
    };
    let real = Real::new(&master, incoming.occurrences.iter().map(|one| one.at));
    let organizer = master
        .property("ORGANIZER")
        .and_then(|organizer| itip::address(&organizer.value))
        .unwrap_or_default();
    for one in &incoming.occurrences {
        // Devices send an occurrence's guests along unchanged, also when the
        // user changed those of the series.
        let at = placed.get(&one.at).copied().unwrap_or(one.at);
        let same_guests = old
            .as_ref()
            .and_then(|old| occurrence_at(old, at).or(old_master))
            .zip(one.attendees.as_ref())
            .is_some_and(|(known, wanted)| {
                let wanted: BTreeSet<String> = wanted
                    .iter()
                    .map(|address| address.to_ascii_lowercase())
                    .filter(|address| !address.eq_ignore_ascii_case(&organizer))
                    .collect();
                events::guests_of(known, &organizer) == wanted
            });
        edit_occurrence(calendar, one, &start, &real, same_guests);
    }
}

/// Keep a repeat ending on the same day when the event moves: UNTIL is a
/// time, before which a later start would lose the last occurrence.
fn move_until(master: &mut Component, was: &Start, start: &Start) {
    let Some(rule) = master.property("RRULE").map(|rule| rule.value.clone()) else {
        return;
    };
    let moved = rule
        .split(';')
        .map(|part| {
            let until = part
                .split_once('=')
                .filter(|(key, _)| key.trim().eq_ignore_ascii_case("UNTIL"))
                .map(|(_, value)| value.trim());
            let last = until.and_then(|until| {
                if until.len() == 8 {
                    return NaiveDate::parse_from_str(until, "%Y%m%d").ok();
                }
                let mut property = Property::new("UNTIL", until);
                property.set_param("TZID", Some(was.tz.name()));
                was.last_day(recur::instant(&property)?)
            });
            match last {
                Some(last) => format!("UNTIL={}", start.until(last)),
                None => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(";");
    master.set_property("RRULE", &moved);
}

/// Bring the exceptions of a series along with a change to the series:
/// they move when only its time of day changed, those of occurrences it no
/// longer has go, and texts and times they shared with the series follow
/// it. Returns where each changed occurrence was, by where it is now.
fn follow_series(
    calendar: &mut Component,
    (old, was): (&Component, &Start),
    (new, start): (&Component, &Start),
    new_rule: bool,
) -> BTreeMap<i64, i64> {
    let length = |series: &Component| span(series).map_or(0, |(from, to, _)| to - from);
    let (old_length, new_length) = (length(old), length(new));
    let mut placed = BTreeMap::new();
    let texts: Vec<(&str, String, Option<Property>)> = ["SUMMARY", "LOCATION", "DESCRIPTION"]
        .into_iter()
        .map(|name| {
            (
                name,
                events::text_of(old, name),
                new.property(name).cloned(),
            )
        })
        .filter(|(name, before, _)| *before != events::text_of(new, name))
        .collect();
    let moved = was != start || old_length != new_length;
    let same_day = was.local.date() == start.local.date() && !was.all_day && !start.all_day;
    // An occurrence's day is kept, and its time follows the series.
    let place = |at: i64| -> i64 {
        if !same_day {
            return at;
        }
        DateTime::from_timestamp(at, 0)
            .map(|time| time.with_timezone(&was.tz).naive_local())
            .filter(|local| local.time() == was.local.time())
            .map_or(at, |local| start.on(local.date()))
    };
    let gone: BTreeSet<i64> = new
        .properties_named("EXDATE")
        .flat_map(dates)
        .map(|(_, at)| place(at))
        .collect();
    let changed: Vec<i64> = calendar
        .components
        .iter()
        .filter_map(|c| c.property("RECURRENCE-ID").and_then(recur::instant))
        .map(place)
        .collect();
    if moved || new_rule {
        let real = Real::new(new, gone.iter().chain(&changed).copied());
        if let Some(master) = events::master_mut(calendar) {
            master.properties.retain(|p| p.name != "EXDATE");
            for at in gone.iter().filter(|at| real.has(**at)) {
                master.properties.push(date_property("EXDATE", *at, start));
            }
        }
        calendar.components.retain_mut(|component| {
            let Some(before) = component.property("RECURRENCE-ID").and_then(recur::instant) else {
                return true;
            };
            let at = place(before);
            if !real.has(at) {
                return false;
            }
            let kept = component.clone();
            placed.insert(at, before);
            // One that was only renamed, say, is still when the series is.
            if span(component) == Some((before, before + old_length, was.all_day)) {
                set_times(component, at, at + new_length, start.all_day, start.tz);
            }
            component.properties.retain(|p| p.name != "RECURRENCE-ID");
            component
                .properties
                .push(date_property("RECURRENCE-ID", at, start));
            if *component != kept {
                events::stamp(component, new);
            }
            true
        });
    }
    for component in &mut calendar.components {
        if component.property("RECURRENCE-ID").is_none() {
            continue;
        }
        let kept = component.clone();
        for (name, before, now) in &texts {
            if events::text_of(component, name) == *before {
                component.properties.retain(|p| p.name != *name);
                component.properties.extend(now.clone());
            }
        }
        if *component != kept {
            events::stamp(component, new);
        }
    }
    placed
}

/// Which starts are occurrences of a series.
struct Real {
    starts: BTreeSet<i64>,
    /// Past this one they were not all worked out.
    known_until: Option<i64>,
}

impl Real {
    fn new(master: &Component, wanted: impl Iterator<Item = i64> + Clone) -> Real {
        let (Some(first), Some(last)) = (wanted.clone().min(), wanted.max()) else {
            return Real {
                starts: BTreeSet::new(),
                known_until: None,
            };
        };
        let starts: BTreeSet<i64> = starts_of(master, first, last.saturating_add(1))
            .into_iter()
            .collect();
        Real {
            known_until: (starts.len() >= recur::MAX_OCCURRENCES as usize)
                .then(|| starts.last().copied())
                .flatten(),
            starts,
        }
    }

    fn has(&self, at: i64) -> bool {
        self.starts.contains(&at) || self.known_until.is_some_and(|known| at > known)
    }
}

fn date_property(name: &str, at: i64, start: &Start) -> Property {
    events::time_property(name, at, start.all_day, start.tz.name())
}

fn occurrence_at(calendar: &Component, at: i64) -> Option<&Component> {
    calendar
        .components
        .iter()
        .find(|c| c.property("RECURRENCE-ID").and_then(recur::instant) == Some(at))
}

/// Write a device's version of one occurrence. One the series does not
/// have is passed over, or it would show as an event of its own. With
/// `same_guests` its guests are those of the stored version.
fn edit_occurrence(
    calendar: &mut Component,
    one: &Occurrence,
    start: &Start,
    real: &Real,
    same_guests: bool,
) {
    let Some(master) = events::master(calendar).cloned() else {
        return;
    };
    let index = calendar
        .components
        .iter()
        .position(|c| c.property("RECURRENCE-ID").and_then(recur::instant) == Some(one.at));
    let is_gone = master
        .properties_named("EXDATE")
        .flat_map(dates)
        .any(|(_, at)| at == one.at);
    if one.deleted
        && (is_gone || index.is_some_and(|index| is_cancelled(&calendar.components[index])))
    {
        return;
    }
    if index.is_none() && !real.has(one.at) {
        return;
    }
    if one.deleted {
        if let Some(index) = index {
            calendar.components.remove(index);
        }
        if let Some(master) = events::master_mut(calendar) {
            master
                .properties
                .push(date_property("EXDATE", one.at, start));
        }
        return;
    }
    if is_gone && let Some(master) = events::master_mut(calendar) {
        bring_back(master, one.at);
    }
    let before = index.map(|index| calendar.components[index].clone());
    let mut event = before.clone().unwrap_or_else(|| {
        let mut event = master.clone();
        event
            .properties
            .retain(|p| !matches!(p.name.as_str(), "RRULE" | "RDATE" | "EXDATE" | "EXRULE"));
        event
            .properties
            .push(date_property("RECURRENCE-ID", one.at, start));
        let length = span(&master).map_or(0, |(from, to, _)| to - from);
        set_times(&mut event, one.at, one.at + length, start.all_day, start.tz);
        event
    });
    if let Some((from, to, all_day)) = span(&event) {
        let now_all_day = one.all_day.unwrap_or(all_day);
        let begins = one.start.unwrap_or(from);
        let ends = one.end.unwrap_or(begins + (to - from));
        if (begins, ends, now_all_day) != (from, to, all_day) && ends >= begins {
            set_times(&mut event, begins, ends, now_all_day, start.tz);
        }
    }
    for (name, value) in [
        ("SUMMARY", &one.summary),
        ("LOCATION", &one.location),
        ("DESCRIPTION", &one.description),
    ] {
        if let Some(value) = value
            && value.trim() != events::text_of(&event, name)
        {
            events::set_text(&mut event, name, value);
        }
    }
    if let Some(reminder) = one.reminder {
        set_reminder(&mut event, reminder);
    }
    if let Some(busy) = one.busy {
        set_busy_status(&mut event, busy);
    }
    if let Some(wanted) = one.sensitivity {
        set_sensitivity(&mut event, wanted);
    }
    if let Some(wanted) = &one.attendees
        && !same_guests
        && let Some(organizer) = event
            .property("ORGANIZER")
            .and_then(|organizer| itip::address(&organizer.value))
    {
        events::set_attendees(&mut event, wanted, &organizer, &Default::default());
    }
    if before.as_ref() == Some(&event) {
        return;
    }
    events::stamp(&mut event, &master);
    match index {
        Some(index) => calendar.components[index] = event,
        None => calendar.components.push(event),
    }
}

fn set_times(event: &mut Component, start: i64, end: i64, all_day: bool, tz: Tz) {
    event
        .properties
        .retain(|p| !matches!(p.name.as_str(), "DTSTART" | "DTEND" | "DURATION"));
    for (name, at) in [("DTSTART", start), ("DTEND", end)] {
        event
            .properties
            .push(events::time_property(name, at, all_day, tz.name()));
    }
}

/// Take one date out of the deleted ones.
fn bring_back(master: &mut Component, at: i64) {
    for property in &mut master.properties {
        if property.name == "EXDATE" {
            property.value = dates(property)
                .into_iter()
                .filter(|(_, deleted)| *deleted != at)
                .map(|(value, _)| value)
                .collect::<Vec<_>>()
                .join(",");
        }
    }
    master
        .properties
        .retain(|p| p.name != "EXDATE" || !p.value.is_empty());
}

/// Whether the stored event is not what the device believes it saved, so
/// that it has to be sent back: a value iCalendar does not have, an
/// exception that was passed over, or a change to someone else's meeting.
fn differs(data: &Element, stored: &Element) -> bool {
    let text = |from: &Element, tag: &str| from.value(tag).unwrap_or_default().trim().to_string();
    let same = |tag: &str| text(data, tag) == text(stored, tag);
    let all_day = text(stored, "Calendar:AllDayEvent");
    let time = |from: &Element, tag: &str| from.value(tag).and_then(|at| parse_time(&at));
    let same_time = |tag: &str| data.child(tag).is_none() || time(data, tag) == time(stored, tag);
    if !same("Calendar:Subject")
        || !same("Calendar:Location")
        || !same("Calendar:Reminder")
        || (data.child("Calendar:AllDayEvent").is_some() && !same("Calendar:AllDayEvent"))
        || ["Calendar:Sensitivity", "Calendar:BusyStatus"]
            .iter()
            .any(|tag| data.child(tag).is_some() && !same(tag))
        // An all-day event's midnights are those of the device's zone.
        || (all_day != "1" && !(same_time("Calendar:StartTime") && same_time("Calendar:EndTime")))
    {
        return true;
    }
    let guests = |from: &Element| {
        attendees(from).map(|list| {
            list.into_iter()
                .map(|address| address.to_ascii_lowercase())
                .collect::<BTreeSet<_>>()
        })
    };
    if let Some(wanted) = guests(data) {
        // The organizer is added to the guests of a meeting.
        let mut has = guests(stored).unwrap_or_default();
        if !wanted.contains(&text(stored, "Calendar:OrganizerEmail").to_ascii_lowercase()) {
            has.remove(&text(stored, "Calendar:OrganizerEmail").to_ascii_lowercase());
        }
        if has != wanted {
            return true;
        }
    }
    let start =
        time(stored, "Calendar:StartTime").and_then(|at| Start::new(at, Tz::UTC, all_day == "1"));
    let repeat = |from: &Element| {
        let device = DeviceDays::of(&text(from, "Calendar:TimeZone"));
        from.child("Calendar:Recurrence")
            .zip(start.as_ref())
            .and_then(|(rule, start)| Repeat::read(rule, start, &device))
    };
    match (repeat(data), repeat(stored)) {
        (None, None) => {}
        (Some(ours), Some(theirs)) if ours.same(&theirs) => {}
        _ => return true,
    }
    let exceptions = |from: &Element| -> BTreeMap<i64, bool> {
        from.child("Calendar:Exceptions")
            .map(|list| {
                list.children_named("Calendar:Exception")
                    .filter_map(|one| {
                        Some((
                            time(one, "Calendar:ExceptionStartTime")?,
                            one.value("Calendar:Deleted").as_deref() == Some("1"),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let has = exceptions(stored);
    all_day != "1"
        && exceptions(data)
            .iter()
            .any(|(at, deleted)| has.get(at) != Some(deleted))
}

/// Store a device's event over `existing`, or as a new one with `uid`.
/// Returns its resource name, and whether the device has to be sent the
/// stored version; `None` when it was refused.
pub(super) fn store_event(
    account: &Account,
    conn: &Connection,
    collection: &Collection,
    existing: Option<&Object>,
    uid: Option<String>,
    data: &Element,
) -> anyhow::Result<Option<(String, bool)>> {
    let me = rmail_common::db::calendar_addresses(&account.state.db_path, &account.user.address)
        .unwrap_or_else(|_| vec![account.user.address.clone()]);
    let previous = existing
        .and_then(|object| text::parse(&object.data).ok())
        .map(|mut calendar| {
            zone::name_zones(&mut calendar);
            calendar
        });
    let Some(incoming) = incoming(data, previous.as_ref(), &account.user.address) else {
        return Ok(None);
    };
    let invited = previous.as_ref().is_some_and(|calendar| {
        me.iter()
            .any(|address| itip::role(calendar, address) == itip::Role::Attendee)
    });
    let name = if let Some(object) = existing.filter(|_| invited) {
        // Someone else's meeting: only what is the user's own is written.
        let written = schedule::write(
            &account.state,
            &account.user,
            conn,
            collection,
            &object.name,
            Notify::Send,
            &mut |current| {
                let current = current
                    .filter(|current| current.etag == object.etag)
                    .ok_or(PutError::PreconditionFailed)?;
                let mut calendar = text::parse(&current.data)
                    .map_err(|error| PutError::InvalidData(format!("{error:#}")))?;
                if let Some(master) = events::master_mut(&mut calendar) {
                    edit_own(&incoming, master);
                }
                Ok(calendar.to_text())
            },
        )?;
        if written.is_err() {
            return Ok(None);
        }
        object.name.clone()
    } else {
        let saved = events::save_with(
            &account.state,
            &session(account),
            &format!("own:{}", collection.name),
            existing.map(|object| object.name.as_str()),
            events::Change {
                fields: incoming.fields.clone(),
                etag: existing.map(|object| object.etag.clone()),
                schedule: true,
                uid,
            },
            &|old, calendar| edit(&incoming, old, calendar),
        )?;
        match saved {
            Ok(name) => name,
            Err(_) => return Ok(None),
        }
    };
    let stored = rmail_common::dav::store::object(conn, collection, &name)?
        .and_then(|object| event_data("AirSync:ApplicationData", &object, &me, VERSION_14_1).ok());
    let echo = stored.is_none_or(|stored| differs(data, &stored));
    Ok(Some((name, echo)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "user@example.test";

    fn at(text: &str) -> i64 {
        parse_time(text).unwrap()
    }

    /// One event, its lines given without line ends.
    fn event(lines: &[&str]) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e\r\n{}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            lines.join("\r\n")
        )
    }

    fn sent(data: &str) -> Element {
        let object = Object {
            name: "e.ics".into(),
            uid: Some("e".into()),
            etag: "1".into(),
            schedule_tag: None,
            data: data.to_string(),
            component: Some("VEVENT".into()),
            start: None,
            end: None,
            modseq: 1,
            modified: 0,
        };
        event_data(
            "AirSync:ApplicationData",
            &object,
            &[ME.to_string()],
            VERSION_14_1,
        )
        .unwrap()
    }

    /// What storing a device's `data` over `existing` makes of it.
    fn stored(existing: Option<&str>, data: &Element) -> Option<Component> {
        let old = existing.map(|data| text::parse(data).unwrap());
        let named = old.clone().map(|mut calendar| {
            zone::name_zones(&mut calendar);
            calendar
        });
        let incoming = incoming(data, named.as_ref(), ME)?;
        let mut calendar =
            events::calendar_with(old.as_ref(), &incoming.fields, "e", ME, &Default::default());
        edit(&incoming, old.as_ref(), &mut calendar);
        Some(calendar)
    }

    /// `element` with `tag` replaced (or, with `None`, left out).
    fn with(element: &Element, tag: &str, value: Option<Element>) -> Element {
        let mut out = element.clone();
        out.children.retain(|c| !c.is(tag));
        out.children.extend(value);
        out
    }

    fn shown(rule: &Element) -> String {
        rule.children
            .iter()
            .map(|c| format!("{}={}", c.name, c.text.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn rule_of(calendar: &Component) -> String {
        events::text_of(events::master(calendar).unwrap(), "RRULE")
    }

    /// Everything but the version, which every save moves on.
    fn content(calendar: &Component) -> String {
        let mut calendar = calendar.clone();
        for component in &mut calendar.components {
            component
                .properties
                .retain(|p| !matches!(p.name.as_str(), "SEQUENCE" | "DTSTAMP"));
            component.properties.sort_by(|a, b| a.name.cmp(&b.name));
        }
        calendar.to_text()
    }

    const TUESDAY: &str = "DTSTART;TZID=Europe/Copenhagen:20260113T090000";
    const TUESDAY_END: &str = "DTEND;TZID=Europe/Copenhagen:20260113T100000";

    #[test]
    fn repeats_map_both_ways() {
        for (rule, element, back) in [
            ("FREQ=DAILY", "Type=0 Interval=1", None),
            (
                "FREQ=DAILY;INTERVAL=3;COUNT=5",
                "Type=0 Interval=3 Occurrences=5",
                None,
            ),
            (
                "FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR",
                "Type=1 Interval=1 DayOfWeek=62",
                Some("FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR"),
            ),
            ("FREQ=WEEKLY", "Type=1 Interval=1 DayOfWeek=4", None),
            (
                "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;WKST=SU",
                "Type=1 Interval=2 DayOfWeek=20 FirstDayOfWeek=0",
                None,
            ),
            (
                "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH",
                "Type=1 Interval=2 DayOfWeek=20 FirstDayOfWeek=1",
                None,
            ),
            ("FREQ=MONTHLY", "Type=2 Interval=1 DayOfMonth=13", None),
            (
                "FREQ=MONTHLY;BYMONTHDAY=20",
                "Type=2 Interval=1 DayOfMonth=20",
                None,
            ),
            (
                "FREQ=MONTHLY;BYDAY=2TU",
                "Type=3 Interval=1 WeekOfMonth=2 DayOfWeek=4",
                None,
            ),
            (
                "FREQ=MONTHLY;INTERVAL=3;BYDAY=-1FR",
                "Type=3 Interval=3 WeekOfMonth=5 DayOfWeek=32",
                None,
            ),
            (
                "FREQ=MONTHLY;BYDAY=TU;BYSETPOS=2",
                "Type=3 Interval=1 WeekOfMonth=2 DayOfWeek=4",
                Some("FREQ=MONTHLY;BYDAY=2TU"),
            ),
            (
                "FREQ=MONTHLY;BYMONTHDAY=-1",
                "Type=3 Interval=1 WeekOfMonth=5 DayOfWeek=127",
                None,
            ),
            (
                "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1",
                "Type=3 Interval=1 WeekOfMonth=5 DayOfWeek=62",
                None,
            ),
            (
                "FREQ=YEARLY",
                "Type=5 Interval=1 DayOfMonth=13 MonthOfYear=1",
                None,
            ),
            (
                "FREQ=YEARLY;BYMONTH=11;BYDAY=4TH",
                "Type=6 Interval=1 WeekOfMonth=4 DayOfWeek=16 MonthOfYear=11",
                None,
            ),
            // The last start is at nine by the clock, summer or winter.
            (
                "FREQ=WEEKLY;UNTIL=20260714T070000Z",
                "Type=1 Interval=1 DayOfWeek=4 Until=20260714T070000Z",
                None,
            ),
            (
                "FREQ=WEEKLY;UNTIL=20260714",
                "Type=1 Interval=1 DayOfWeek=4 Until=20260714T070000Z",
                Some("FREQ=WEEKLY;UNTIL=20260714T070000Z"),
            ),
        ] {
            let text = event(&[TUESDAY, TUESDAY_END, &format!("RRULE:{rule}")]);
            let out = sent(&text);
            let recurrence = out.child("Calendar:Recurrence").expect(rule);
            assert_eq!(shown(recurrence), element, "{rule}");
            // A device that makes the same series gets the same rule.
            let made = stored(None, &out).expect(rule);
            assert_eq!(rule_of(&made), back.unwrap_or(rule));
            assert_eq!(
                events::master(&made)
                    .unwrap()
                    .property("DTSTART")
                    .unwrap()
                    .param("TZID"),
                Some("Europe/Berlin"),
                "in a zone with the same clock"
            );
        }
    }

    #[test]
    fn weekdays_are_those_of_the_events_zone() {
        // Monday at eight in Sydney is Sunday in UTC.
        let text = event(&[
            "DTSTART;TZID=Australia/Sydney:20260302T080000",
            "DTEND;TZID=Australia/Sydney:20260302T090000",
            "RRULE:FREQ=WEEKLY;BYDAY=MO",
        ]);
        let out = sent(&text);
        assert_eq!(
            out.value("Calendar:StartTime").as_deref(),
            Some("20260301T210000Z")
        );
        assert_eq!(
            out.child("Calendar:Recurrence")
                .and_then(|r| r.value("Calendar:DayOfWeek"))
                .as_deref(),
            Some("2")
        );
        let rules = Rules::from_blob(&out.value("Calendar:TimeZone").unwrap()).unwrap();
        // Before and after summer time ends on 5 April.
        assert_eq!(rules.offset(at("20260301T210000Z")), 11 * 3600);
        assert_eq!(rules.offset(at("20260412T220000Z")), 10 * 3600);
        // A device with the same clock makes the same series of it.
        let made = stored(None, &out).unwrap();
        let mondays = recur::occurrences(&made, at("20260301T000000Z"), at("20260420T000000Z"));
        assert_eq!(
            mondays.iter().map(|o| compact(o.start)).collect::<Vec<_>>(),
            [
                "20260301T210000Z",
                "20260308T210000Z",
                "20260315T210000Z",
                "20260322T210000Z",
                "20260329T210000Z",
                "20260405T220000Z",
                "20260412T220000Z",
                "20260419T220000Z",
            ]
        );
    }

    #[test]
    fn what_activesync_cannot_say_is_sent_near_and_kept() {
        for (rule, near) in [
            (
                "FREQ=MONTHLY;BYMONTHDAY=13,28",
                Some("Type=2 Interval=1 DayOfMonth=13"),
            ),
            (
                "FREQ=MONTHLY;BYDAY=2TU,4TU;COUNT=4",
                Some("Type=3 Interval=1 WeekOfMonth=2 DayOfWeek=4 Until=20260224T080000Z"),
            ),
            (
                "FREQ=YEARLY;BYMONTH=1,7",
                Some("Type=5 Interval=1 DayOfMonth=13 MonthOfYear=1"),
            ),
            ("FREQ=WEEKLY;BYMONTH=1", None),
            ("FREQ=HOURLY;COUNT=3", None),
            ("FREQ=MONTHLY;BYDAY=5TU", None),
            ("FREQ=YEARLY;BYWEEKNO=20", None),
            (
                "FREQ=DAILY;COUNT=1200",
                Some("Type=0 Interval=1 Until=20290426T070000Z"),
            ),
        ] {
            let text = event(&[
                TUESDAY,
                TUESDAY_END,
                "SUMMARY:Old",
                &format!("RRULE:{rule}"),
                "RDATE;TZID=Europe/Copenhagen:20260301T090000",
            ]);
            let out = sent(&text);
            assert_eq!(
                out.child("Calendar:Recurrence").map(shown).as_deref(),
                near,
                "{rule}"
            );
            // The user changes the title only.
            let renamed = with(
                &out,
                "Calendar:Subject",
                Some(Element::text("Calendar:Subject", "New")),
            );
            let now = stored(Some(&text), &renamed).unwrap();
            assert_eq!(rule_of(&now), rule);
            assert_eq!(
                content(&now),
                content(&text::parse(&text.replace("SUMMARY:Old", "SUMMARY:New")).unwrap())
            );
        }
    }

    #[test]
    fn an_event_that_comes_back_unchanged_stays_as_it_was() {
        let alarms = "BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-P1D\r\nSUMMARY:Mail\r\nEND:VALARM\r\n\
             BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=START:-PT30M\r\nX-KEPT:1\r\nEND:VALARM\r\n\
             BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT5M\r\nEND:VALARM";
        let text = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e\r\n{TUESDAY}\r\n{TUESDAY_END}\r\n\
             SUMMARY:Stand-up\r\nLOCATION:Room 1\r\nDESCRIPTION:One\\ntwo\r\nCLASS:CONFIDENTIAL\r\nTRANSP:TRANSPARENT\r\n\
             CATEGORIES:Work\r\nRRULE:FREQ=WEEKLY\r\nEXDATE;TZID=Europe/Copenhagen:20260120T090000,20260127T090000\r\n{alarms}\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;TZID=Europe/Copenhagen:20260203T090000\r\n\
             DTSTART;TZID=Europe/Copenhagen:20260203T140000\r\nDTEND;TZID=Europe/Copenhagen:20260203T150000\r\nSUMMARY:Later\r\nX-OWN:kept\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;TZID=Europe/Copenhagen:20260707T090000\r\n\
             DTSTART;TZID=Europe/Copenhagen:20260707T090000\r\nDTEND;TZID=Europe/Copenhagen:20260707T100000\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let out = sent(&text);
        for (tag, value) in [
            ("Calendar:Reminder", "30"),
            ("Calendar:Sensitivity", "3"),
            ("Calendar:BusyStatus", "0"),
        ] {
            assert_eq!(out.value(tag).as_deref(), Some(value), "{tag}");
        }
        let exceptions = out.child("Calendar:Exceptions").unwrap();
        let list: Vec<_> = exceptions
            .children
            .iter()
            .map(|one| {
                (
                    one.value("Calendar:ExceptionStartTime").unwrap(),
                    one.value("Calendar:Deleted").unwrap_or_default(),
                    one.value("Calendar:StartTime").unwrap_or_default(),
                )
            })
            .collect();
        let row = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
        assert_eq!(
            list,
            [
                row("20260120T080000Z", "1", ""),
                row("20260127T080000Z", "1", ""),
                row("20260203T080000Z", "", "20260203T130000Z"),
                row("20260707T070000Z", "1", ""),
            ]
        );
        assert_eq!(
            exceptions.children[2].value("Calendar:Subject").as_deref(),
            Some("Later")
        );
        let same = stored(Some(&text), &out).unwrap();
        assert_eq!(content(&same), content(&text::parse(&text).unwrap()));
        assert!(!differs(&out, &sent(&same.to_text())));
        // A phone may leave the exceptions and the text out of a change.
        let brief = with(
            &with(&out, "Calendar:Exceptions", None),
            "AirSyncBase:Body",
            None,
        );
        let same = stored(Some(&text), &brief).unwrap();
        assert_eq!(content(&same), content(&text::parse(&text).unwrap()));

        // The alarm is moved, then turned off; the others stay.
        let later = with(
            &out,
            "Calendar:Reminder",
            Some(Element::text("Calendar:Reminder", "10")),
        );
        let now = stored(Some(&text), &later).unwrap().to_text();
        assert!(
            now.contains("TRIGGER:-PT10M") && now.contains("X-KEPT:1") && now.contains("-P1D"),
            "{now}"
        );
        let off = with(&out, "Calendar:Reminder", None);
        let now = stored(Some(&text), &off).unwrap();
        let left = now.to_text();
        assert!(
            !left.contains("-PT30M") && left.contains("-PT5M") && left.contains("-P1D"),
            "{left}"
        );
        assert!(differs(&off, &sent(&left)), "the phone hears of the other");
    }

    fn exception(at: &str, children: &[Element]) -> Element {
        let mut one = Element::new("Calendar:Exception")
            .with(Element::text("Calendar:ExceptionStartTime", at));
        one.children.extend(children.iter().cloned());
        one
    }

    fn with_exceptions(data: &Element, list: Vec<Element>) -> Element {
        let mut exceptions = Element::new("Calendar:Exceptions");
        exceptions.children = list;
        with(data, "Calendar:Exceptions", Some(exceptions))
    }

    #[test]
    fn a_phone_deletes_and_moves_single_occurrences() {
        let text = event(&[
            TUESDAY,
            TUESDAY_END,
            "SUMMARY:Stand-up",
            "LOCATION:Room 1",
            "RRULE:FREQ=WEEKLY",
            "EXDATE;TZID=Europe/Copenhagen:20260120T090000",
        ]);
        let change = with_exceptions(
            &sent(&text),
            vec![
                exception(
                    "20260127T080000Z",
                    &[Element::text("Calendar:Deleted", "1")],
                ),
                // In summer the occurrence is at seven UTC.
                exception(
                    "20260707T070000Z",
                    &[
                        Element::text("Calendar:StartTime", "20260708T110000Z"),
                        Element::text("Calendar:EndTime", "20260708T120000Z"),
                        Element::text("Calendar:Subject", "Moved"),
                    ],
                ),
                // Deleted before, and back at its time.
                exception(
                    "20260120T080000Z",
                    &[Element::text("Calendar:Location", "Room 2")],
                ),
                // Not an occurrence of the series.
                exception(
                    "20260708T070000Z",
                    &[Element::text("Calendar:Subject", "Ghost")],
                ),
            ],
        );
        let now = stored(Some(&text), &change).unwrap();
        let written = now.to_text();
        assert!(
            written.contains("EXDATE;TZID=Europe/Copenhagen:20260127T090000\r\n")
                && !written.contains("EXDATE;TZID=Europe/Copenhagen:20260120")
                && !written.contains("Ghost"),
            "{written}"
        );
        let july = recur::occurrences(&now, at("20260707T000000Z"), at("20260709T000000Z"));
        assert_eq!(july.len(), 1);
        assert_eq!(compact(july[0].start), "20260708T110000Z");
        let moved = &now.components[july[0].component];
        assert_eq!(events::text_of(moved, "SUMMARY"), "Moved");
        assert_eq!(events::text_of(moved, "LOCATION"), "Room 1");
        assert!(moved.property("RRULE").is_none());
        let january = recur::occurrences(&now, at("20260119T000000Z"), at("20260129T000000Z"));
        assert_eq!(january.len(), 1);
        assert_eq!(
            events::text_of(&now.components[january[0].component], "LOCATION"),
            "Room 2"
        );
        assert!(
            differs(&change, &sent(&written)),
            "the phone's ghost goes when it is sent the stored version"
        );
        // Sending the result back changes nothing.
        let again = stored(Some(&written), &sent(&written)).unwrap();
        assert_eq!(content(&again), content(&now));
    }

    #[test]
    fn exceptions_follow_a_series_that_moves() {
        let text = event(&[
            TUESDAY,
            TUESDAY_END,
            "SUMMARY:Stand-up",
            "RRULE:FREQ=WEEKLY;UNTIL=20260714T070000Z",
            "EXDATE;TZID=Europe/Copenhagen:20260707T090000",
        ])
        .replace(
            "END:VCALENDAR",
            "BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;TZID=Europe/Copenhagen:20260203T090000\r\n\
             DTSTART;TZID=Europe/Copenhagen:20260203T140000\r\nDTEND;TZID=Europe/Copenhagen:20260203T150000\r\nSUMMARY:Stand-up\r\nEND:VEVENT\r\nEND:VCALENDAR",
        );
        let out = sent(&text);
        let at_ten = |data: &Element| {
            let data = with(
                data,
                "Calendar:StartTime",
                Some(Element::text("Calendar:StartTime", "20260113T090000Z")),
            );
            let data = with(
                &data,
                "Calendar:EndTime",
                Some(Element::text("Calendar:EndTime", "20260113T100000Z")),
            );
            with(
                &data,
                "Calendar:Subject",
                Some(Element::text("Calendar:Subject", "Sit-down")),
            )
        };
        let now = stored(
            Some(&text),
            &with(&at_ten(&out), "Calendar:Exceptions", None),
        )
        .unwrap();
        let written = now.to_text();
        assert!(
            written.contains("EXDATE;TZID=Europe/Copenhagen:20260707T100000")
                && written.contains("RECURRENCE-ID;TZID=Europe/Copenhagen:20260203T100000")
                && written.contains("DTSTART;TZID=Europe/Copenhagen:20260203T140000")
                && !written.contains("Stand-up"),
            "{written}"
        );
        let last = recur::occurrences(&now, at("20260701T000000Z"), at("20270101T000000Z"));
        assert_eq!(
            last.iter().map(|o| compact(o.start)).collect::<Vec<_>>(),
            ["20260714T080000Z"],
            "the deleted one stays away and the last one stays"
        );

        // On another weekday the old exceptions mean nothing.
        let wednesday = with(
            &with(
                &with(
                    &out,
                    "Calendar:StartTime",
                    Some(Element::text("Calendar:StartTime", "20260114T080000Z")),
                ),
                "Calendar:EndTime",
                Some(Element::text("Calendar:EndTime", "20260114T090000Z")),
            ),
            "Calendar:Recurrence",
            Some(
                Element::new("Calendar:Recurrence")
                    .with(Element::text("Calendar:Type", "1"))
                    .with(Element::text("Calendar:Interval", "1"))
                    .with(Element::text("Calendar:DayOfWeek", "8")),
            ),
        );
        let now = stored(Some(&text), &wednesday).unwrap();
        assert_eq!(rule_of(&now), "FREQ=WEEKLY");
        assert!(
            !now.to_text().contains("EXDATE") && !now.to_text().contains("RECURRENCE-ID"),
            "{}",
            now.to_text()
        );
        // Neither do they when it no longer repeats.
        let once = with(
            &with(&out, "Calendar:Recurrence", None),
            "Calendar:Exceptions",
            None,
        );
        let now = stored(Some(&text), &once).unwrap();
        assert_eq!(rule_of(&now), "");
        assert_eq!(now.components.len(), 1);
    }

    #[test]
    fn all_day_series_keep_their_dates() {
        let text = event(&[
            "DTSTART;VALUE=DATE:20260325",
            "DTEND;VALUE=DATE:20260326",
            "SUMMARY:Bins",
            "RRULE:FREQ=WEEKLY;INTERVAL=2;UNTIL=20260506",
            "EXDATE;VALUE=DATE:20260408",
        ]);
        let out = sent(&text);
        assert_eq!(
            out.value("Calendar:TimeZone"),
            Some(Rules::UTC.blob()),
            "midnights in UTC"
        );
        assert_eq!(
            shown(out.child("Calendar:Recurrence").unwrap()),
            "Type=1 Interval=2 DayOfWeek=8 Until=20260506T000000Z FirstDayOfWeek=1"
        );
        let same = stored(Some(&text), &out).unwrap();
        assert_eq!(content(&same), content(&text::parse(&text).unwrap()));

        // From a phone in Copenhagen: its midnights, across the change to
        // summer time on 29 March.
        let mut data = Element::new("AirSync:ApplicationData")
            .with(Element::text(
                "Calendar:TimeZone",
                Rules::of(Tz::Europe__Copenhagen, at("20260325T000000Z"), 2026).blob(),
            ))
            .with(Element::text("Calendar:AllDayEvent", "1"))
            .with(Element::text("Calendar:StartTime", "20260324T230000Z"))
            .with(Element::text("Calendar:EndTime", "20260325T230000Z"))
            .with(Element::text("Calendar:Subject", "Bins"))
            .with(
                Element::new("Calendar:Recurrence")
                    .with(Element::text("Calendar:Type", "1"))
                    .with(Element::text("Calendar:Interval", "2"))
                    .with(Element::text("Calendar:DayOfWeek", "8"))
                    .with(Element::text("Calendar:Until", "20260505T220000Z")),
            );
        data = with_exceptions(
            &data,
            vec![exception(
                "20260407T220000Z",
                &[Element::text("Calendar:Deleted", "1")],
            )],
        );
        let made = stored(None, &data).unwrap();
        assert_eq!(content(&made), {
            let mut wanted = text::parse(&text).unwrap();
            wanted.set_property("PRODID", "-//rMail//webmail//EN");
            content(&wanted)
        });
    }

    #[test]
    fn nonsense_from_a_device_is_refused() {
        let good = sent(&event(&[TUESDAY, TUESDAY_END, "RRULE:FREQ=DAILY"]));
        assert!(stored(None, &good).is_some());
        let rule = |children: &[(&str, &str)]| {
            let mut rule = Element::new("Calendar:Recurrence");
            for (tag, value) in children {
                rule.push(Element::text(tag, *value));
            }
            with(&good, "Calendar:Recurrence", Some(rule))
        };
        for bad in [
            rule(&[]),
            rule(&[("Calendar:Type", "4")]),
            rule(&[("Calendar:Type", "9")]),
            rule(&[("Calendar:Type", "0"), ("Calendar:Interval", "1000")]),
            rule(&[("Calendar:Type", "0"), ("Calendar:Interval", "-1")]),
            rule(&[("Calendar:Type", "1"), ("Calendar:DayOfWeek", "128")]),
            rule(&[("Calendar:Type", "1"), ("Calendar:DayOfWeek", "0")]),
            rule(&[("Calendar:Type", "2"), ("Calendar:DayOfMonth", "32")]),
            rule(&[("Calendar:Type", "5"), ("Calendar:MonthOfYear", "13")]),
            rule(&[("Calendar:Type", "0"), ("Calendar:Occurrences", "0")]),
            rule(&[("Calendar:Type", "0"), ("Calendar:Until", "soon")]),
            // A lunar calendar's months are not ours.
            rule(&[("Calendar:Type", "2"), ("Calendar:CalendarType", "15")]),
            with(
                &good,
                "Calendar:StartTime",
                Some(Element::text("Calendar:StartTime", "tomorrow")),
            ),
            with(
                &good,
                "Calendar:Reminder",
                Some(Element::text("Calendar:Reminder", "4294967295")),
            ),
            with(
                &good,
                "Calendar:BusyStatus",
                Some(Element::text("Calendar:BusyStatus", "9")),
            ),
            with_exceptions(
                &good,
                vec![
                    Element::new("Calendar:Exception").with(Element::text("Calendar:Deleted", "1")),
                ],
            ),
            with_exceptions(
                &good,
                vec![exception(
                    "20260114T080000Z",
                    &[
                        Element::text("Calendar:StartTime", "20260114T080000Z"),
                        Element::text("Calendar:EndTime", "20260113T080000Z"),
                    ],
                )],
            ),
            with_exceptions(
                &good,
                (0..=MAX_EXCEPTIONS)
                    .map(|_| exception("20260114T080000Z", &[]))
                    .collect(),
            ),
        ] {
            assert!(stored(None, &bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_long_series_with_many_exceptions_is_sent_in_part() {
        let mut lines = vec![
            TUESDAY.to_string(),
            TUESDAY_END.to_string(),
            "RRULE:FREQ=DAILY".to_string(),
        ];
        let first = NaiveDate::from_ymd_opt(2026, 1, 14).unwrap();
        for day in first.iter_days().take(300) {
            lines.push(format!(
                "EXDATE;TZID=Europe/Copenhagen:{}T090000",
                day.format("%Y%m%d")
            ));
        }
        let text = event(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        let out = sent(&text);
        let list = &out.child("Calendar:Exceptions").unwrap().children;
        assert_eq!(list.len(), MAX_EXCEPTIONS);
        assert_eq!(
            list.last()
                .unwrap()
                .value("Calendar:ExceptionStartTime")
                .as_deref(),
            Some("20261109T080000Z"),
            "the newest ones"
        );
        let same = stored(Some(&text), &out).unwrap();
        assert_eq!(
            content(&same).matches("EXDATE").count(),
            300,
            "those the phone was not sent are kept"
        );
    }

    #[test]
    fn an_outlook_series_is_read_in_its_own_zone() {
        let zone = "BEGIN:VTIMEZONE\r\nTZID:Romance Standard Time\r\n\
             BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n\
             BEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n\
             END:VTIMEZONE\r\n";
        let text = event(&[
            "DTSTART;TZID=Romance Standard Time:20260706T000500",
            "DTEND;TZID=Romance Standard Time:20260706T010500",
            "RRULE:FREQ=WEEKLY;BYDAY=MO",
            "EXDATE;TZID=Romance Standard Time:20260713T000500",
        ])
        .replacen("BEGIN:VEVENT", &format!("{zone}BEGIN:VEVENT"), 1);
        let out = sent(&text);
        assert_eq!(
            out.value("Calendar:StartTime").as_deref(),
            Some("20260705T220500Z")
        );
        assert_eq!(
            shown(out.child("Calendar:Recurrence").unwrap()),
            "Type=1 Interval=1 DayOfWeek=2"
        );
        let now = stored(Some(&text), &out).unwrap();
        let found = recur::occurrences(&now, at("20260701T000000Z"), at("20260725T000000Z"));
        assert_eq!(
            found.iter().map(|o| compact(o.start)).collect::<Vec<_>>(),
            ["20260705T220500Z", "20260719T220500Z"]
        );
    }

    #[test]
    fn an_all_day_series_ends_on_the_phones_date() {
        for tz in [
            Tz::Europe__Copenhagen,
            Tz::Pacific__Auckland,
            Tz::Pacific__Kiritimati,
            Tz::Asia__Kolkata,
            Tz::America__Los_Angeles,
            Tz::Pacific__Honolulu,
            Tz::UTC,
        ] {
            for last in ["20260110", "20260710"] {
                let day = NaiveDate::parse_from_str(last, "%Y%m%d").unwrap();
                let midnight = |day: NaiveDate| instant(tz, day.and_time(NaiveTime::MIN));
                let first = midnight(NaiveDate::from_ymd_opt(2026, 1, 2).unwrap());
                let phone = |until: i64| {
                    Element::new("AirSync:ApplicationData")
                        .with(Element::text(
                            "Calendar:TimeZone",
                            Rules::of(tz, first, 2026).blob(),
                        ))
                        .with(Element::text("Calendar:AllDayEvent", "1"))
                        .with(Element::text("Calendar:StartTime", compact(first)))
                        .with(Element::text("Calendar:EndTime", compact(first + DAY)))
                        .with(Element::text("Calendar:Subject", "Bins"))
                        .with(
                            Element::new("Calendar:Recurrence")
                                .with(Element::text("Calendar:Type", "0"))
                                .with(Element::text("Calendar:Interval", "1"))
                                .with(Element::text("Calendar:Until", compact(until))),
                        )
                };
                let rule = format!("FREQ=DAILY;UNTIL={last}");
                let utc = day.and_time(NaiveTime::MIN).and_utc().timestamp();
                let next = midnight(day.succ_opt().unwrap());
                for until in [utc, midnight(day), midnight(day) + 3600, next - 1] {
                    // The same time again and again, as phones send it.
                    let mut data = None;
                    for _ in 0..3 {
                        let now = stored(data.as_deref(), &phone(until)).unwrap();
                        assert_eq!(rule_of(&now), rule, "{tz} {}", compact(until));
                        data = Some(now.to_text());
                    }
                }
            }
        }
        // Without a zone the nearest midnight has to do.
        let nowhere = DeviceDays::of("");
        assert_eq!(
            nowhere.date(at("20260709T220000Z")),
            NaiveDate::from_ymd_opt(2026, 7, 10)
        );
        assert_eq!(nowhere.date(i64::MAX), None);
        let west = DeviceDays::of(&Rules::of(Tz::Pacific__Honolulu, 0, 2026).blob());
        assert_eq!(west.date(i64::MIN + 1), None);
    }

    /// A weekly meeting with Bob and Carol, one occurrence of it moved.
    fn meeting() -> String {
        let people = "ORGANIZER:mailto:user@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:user@example.test\r\n\
             ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@remote.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:carol@remote.test";
        event(&[
            TUESDAY,
            TUESDAY_END,
            "SUMMARY:Stand-up",
            "RRULE:FREQ=WEEKLY",
            people,
        ])
        .replace(
            "END:VCALENDAR",
            &format!(
                "BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;TZID=Europe/Copenhagen:20260203T090000\r\n\
                 DTSTART;TZID=Europe/Copenhagen:20260203T140000\r\nDTEND;TZID=Europe/Copenhagen:20260203T150000\r\n\
                 SUMMARY:Stand-up\r\n{}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:guest@remote.test\r\nEND:VEVENT\r\nEND:VCALENDAR",
                people.replace("NEEDS-ACTION", "TENTATIVE")
            ),
        )
    }

    fn guests(addresses: &[&str]) -> Element {
        addresses
            .iter()
            .fold(Element::new("Calendar:Attendees"), |list, address| {
                list.with(
                    Element::new("Calendar:Attendee")
                        .with(Element::text("Calendar:Email", *address))
                        .with(Element::text("Calendar:Name", *address)),
                )
            })
    }

    #[test]
    fn a_change_of_guests_reaches_the_moved_occurrences() {
        let text = meeting();
        let out = sent(&text);
        let echoed = out.child("Calendar:Exceptions").unwrap().children[0].clone();
        assert!(echoed.child("Calendar:Attendees").is_some());
        let changed = with(
            &out,
            "Calendar:Attendees",
            Some(guests(&["carol@remote.test", "dora@remote.test"])),
        );
        // Whether or not the phone sends its occurrences along.
        for data in [with(&changed, "Calendar:Exceptions", None), changed.clone()] {
            let now = stored(Some(&text), &data).unwrap();
            let listed = |index: usize| events::guests_of(&now.components[index], ME);
            let set = |all: &[&str]| all.iter().map(|a| a.to_string()).collect::<BTreeSet<_>>();
            assert_eq!(listed(0), set(&["carol@remote.test", "dora@remote.test"]));
            assert_eq!(
                listed(1),
                set(&["carol@remote.test", "dora@remote.test", "guest@remote.test"]),
                "the one invited to this occurrence only stays"
            );
            assert!(now.to_text().contains("PARTSTAT=TENTATIVE:mailto:carol"));
            let before = text::parse(&text).unwrap();
            let messages = itip::organizer_messages(Some(&before), Some(&now), ME);
            let to = |who: &str| {
                messages
                    .iter()
                    .filter(|m| m.recipients.iter().any(|r| r == who))
                    .collect::<Vec<_>>()
            };
            let bob = to("bob@remote.test");
            assert_eq!(bob.len(), 1, "cancelled, and not invited again");
            assert_eq!(bob[0].method, itip::Method::Cancel);
            let dora = to("dora@remote.test");
            assert_eq!(dora.len(), 1);
            let invitation = dora[0].calendar.to_text();
            assert!(
                invitation.contains("DTSTART;TZID=Europe/Copenhagen:20260203T140000")
                    && !invitation.contains("EXDATE"),
                "{invitation}"
            );
        }
        // Guests chosen for the one occurrence are kept as chosen.
        let chosen = with(
            &echoed,
            "Calendar:Attendees",
            Some(guests(&["bob@remote.test"])),
        );
        let now = stored(Some(&text), &with_exceptions(&changed, vec![chosen])).unwrap();
        assert_eq!(
            events::guests_of(&now.components[1], ME)
                .into_iter()
                .collect::<Vec<_>>(),
            ["bob@remote.test"]
        );
        // The last guest gone, it is no meeting any more, nowhere.
        let nobody = with(
            &with(&out, "Calendar:Exceptions", None),
            "Calendar:Attendees",
            Some(guests(&[])),
        );
        let alone = text.replace(
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:guest@remote.test\r\n",
            "",
        );
        let now = stored(Some(&alone), &nobody).unwrap().to_text();
        assert!(
            !now.contains("ATTENDEE") && !now.contains("ORGANIZER"),
            "{now}"
        );
    }

    #[test]
    fn an_occurrence_that_was_only_renamed_moves_with_its_series() {
        let text = event(&[TUESDAY, TUESDAY_END, "SUMMARY:Stand-up", "RRULE:FREQ=WEEKLY"]).replace(
            "END:VCALENDAR",
            "BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;TZID=Europe/Copenhagen:20260203T090000\r\n\
             DTSTART;TZID=Europe/Copenhagen:20260203T090000\r\nDURATION:PT1H\r\nSUMMARY:Review\r\nEND:VEVENT\r\nEND:VCALENDAR",
        );
        let out = with(&sent(&text), "Calendar:Exceptions", None);
        let at = |start: &str, end: &str| {
            let data = with(
                &out,
                "Calendar:StartTime",
                Some(Element::text("Calendar:StartTime", start)),
            );
            let data = with(
                &data,
                "Calendar:EndTime",
                Some(Element::text("Calendar:EndTime", end)),
            );
            stored(Some(&text), &data).unwrap().to_text()
        };
        // An hour later and half an hour longer; and only longer.
        let now = at("20260113T090000Z", "20260113T103000Z");
        for line in [
            "RECURRENCE-ID;TZID=Europe/Copenhagen:20260203T100000",
            "DTSTART;TZID=Europe/Copenhagen:20260203T100000",
            "DTEND;TZID=Europe/Copenhagen:20260203T113000",
            "SUMMARY:Review",
        ] {
            assert!(now.contains(line), "{line} in {now}");
        }
        let now = at("20260113T080000Z", "20260113T093000Z");
        assert!(
            now.contains("DTEND;TZID=Europe/Copenhagen:20260203T103000"),
            "{now}"
        );
    }
}
