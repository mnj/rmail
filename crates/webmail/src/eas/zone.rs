//! Time zones as ActiveSync writes them: a Windows TIME_ZONE_INFORMATION
//! (MS-ASDTYPE), which holds one year's rules and no zone name.
//! Calendar objects name IANA zones (or describe one in a VTIMEZONE), so
//! both directions go through `Rules`: the offsets and the two clock
//! changes of a year.

use std::collections::BTreeSet;

use base64::Engine;
use chrono::{DateTime, Datelike, Days, NaiveDate, NaiveDateTime, Offset, TimeZone, Timelike};
use chrono_tz::Tz;
use rmail_common::dav::text::Component;

const BLOB_BYTES: usize = 172;
const DAY: i64 = 86_400;

/// Zones tried before all others for a device's rules, so that a common
/// one is named for rules that several share.
const COMMON: &[Tz] = &[
    Tz::UTC,
    Tz::Europe__London,
    Tz::Europe__Berlin,
    Tz::Europe__Helsinki,
    Tz::Europe__Istanbul,
    Tz::Europe__Moscow,
    Tz::America__New_York,
    Tz::America__Chicago,
    Tz::America__Denver,
    Tz::America__Phoenix,
    Tz::America__Los_Angeles,
    Tz::America__Anchorage,
    Tz::Pacific__Honolulu,
    Tz::America__Halifax,
    Tz::America__St_Johns,
    Tz::America__Bogota,
    Tz::America__Sao_Paulo,
    Tz::Africa__Lagos,
    Tz::Africa__Johannesburg,
    Tz::Africa__Nairobi,
    Tz::Asia__Dubai,
    Tz::Asia__Karachi,
    Tz::Asia__Kolkata,
    Tz::Asia__Dhaka,
    Tz::Asia__Bangkok,
    Tz::Asia__Shanghai,
    Tz::Asia__Tokyo,
    Tz::Australia__Brisbane,
    Tz::Australia__Sydney,
    Tz::Australia__Darwin,
    Tz::Australia__Adelaide,
    Tz::Pacific__Auckland,
];

/// When in a year the clocks change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Change {
    month: u32,
    /// Which `day` of the month: 1 to 4, or 5 for the last. 0 when `day`
    /// is a date instead of a weekday.
    week: u32,
    /// The weekday, from Sunday, or the day of the month.
    day: u32,
    /// Seconds after midnight, on the clock before the change.
    time: u32,
}

impl Change {
    /// The local time of the change in `year`, on the clock before it.
    fn on(&self, year: i32) -> Option<NaiveDateTime> {
        let date = if self.week == 0 {
            NaiveDate::from_ymd_opt(year, self.month, self.day)?
        } else {
            let first = NaiveDate::from_ymd_opt(year, self.month, 1)?;
            let ahead = (self.day + 7 - first.weekday().num_days_from_sunday()) % 7;
            let mut day = 1 + ahead + 7 * (self.week - 1);
            while NaiveDate::from_ymd_opt(year, self.month, day).is_none() {
                day = day.checked_sub(7)?;
            }
            NaiveDate::from_ymd_opt(year, self.month, day)?
        };
        date.and_hms_opt(self.time / 3600, self.time / 60 % 60, self.time % 60)
    }
}

/// Offsets are seconds east of UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Rules {
    standard: i32,
    /// The summer offset, the change to it and the change back.
    summer: Option<(i32, Change, Change)>,
}

/// The offset of `tz` at an instant.
fn offset(tz: Tz, at: i64) -> i32 {
    DateTime::from_timestamp(at, 0).map_or(0, |time| {
        tz.offset_from_utc_datetime(&time.naive_utc())
            .fix()
            .local_minus_utc()
    })
}

fn new_year(year: i32) -> i64 {
    NaiveDate::from_ymd_opt(year, 1, 1)
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map_or(0, |time| time.and_utc().timestamp())
}

fn year_of(at: i64) -> i32 {
    DateTime::from_timestamp(at, 0).map_or(1970, |time| time.year())
}

pub(super) fn this_year() -> i32 {
    chrono::Utc::now().year()
}

/// The clock changes of `tz` in `year`, as the first second after each.
fn changes(tz: Tz, year: i32) -> Vec<i64> {
    let mut found = Vec::new();
    let (mut at, end) = (new_year(year), new_year(year + 1));
    while at < end {
        let next = at + DAY;
        let before = offset(tz, at);
        if offset(tz, next) != before {
            let (mut low, mut high) = (at, next);
            while high - low > 1 {
                let middle = low + (high - low) / 2;
                if offset(tz, middle) == before {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            found.push(high);
        }
        at = next;
    }
    found
}

/// The change at `at` as a rule: of the ways to count its weekday in the
/// month, the one that also gives the changes of the years after.
fn change_at(tz: Tz, at: i64) -> Option<Change> {
    let before = offset(tz, at - 1);
    let local = DateTime::from_timestamp(at + i64::from(before), 0)?.naive_utc();
    let day = local.day();
    let rule = |week| Change {
        month: local.month(),
        week,
        day: local.weekday().num_days_from_sunday(),
        time: local.num_seconds_from_midnight(),
    };
    let last = (local.date() + Days::new(7)).month() != local.month();
    let holds = |change: &Change| {
        (1..=5)
            .filter_map(|ahead| change.on(local.year() + ahead))
            .map(|time| time.and_utc().timestamp() - i64::from(before))
            .filter(|at| offset(tz, at - 1) == before && offset(tz, *at) != before)
            .count()
    };
    let mut candidates = Vec::new();
    if day <= 28 {
        candidates.push(rule((day - 1) / 7 + 1));
    }
    if last {
        candidates.push(rule(5));
    }
    candidates.into_iter().max_by_key(holds)
}

fn rules_in(tz: Tz, year: i32) -> Rules {
    let found = changes(tz, year);
    let fixed = Rules {
        standard: offset(tz, new_year(year)),
        summer: None,
    };
    let [first, second] = found[..] else {
        return fixed;
    };
    let (winter, summer) = (offset(tz, first - 1), offset(tz, first));
    if offset(tz, second) != winter {
        return fixed;
    }
    let (Some(first), Some(second)) = (change_at(tz, first), change_at(tz, second)) else {
        return fixed;
    };
    if summer > winter {
        Rules {
            standard: winter,
            summer: Some((summer, first, second)),
        }
    } else {
        Rules {
            standard: summer,
            summer: Some((winter, second, first)),
        }
    }
}

impl Rules {
    pub(super) const UTC: Rules = Rules {
        standard: 0,
        summer: None,
    };

    /// The rules of `tz` for an event at `start`. They stand for every
    /// year of a series, so this year's are sent for one that began
    /// earlier, unless they would move its start.
    pub(super) fn of(tz: Tz, start: i64, this_year: i32) -> Rules {
        let year = year_of(start).clamp(1970, 2090);
        let current = this_year.clamp(year, 2090);
        let rules = rules_in(tz, current);
        if current == year || rules.offset(start) == offset(tz, start) {
            return rules;
        }
        rules_in(tz, year)
    }

    /// The instants of a year's changes: to summer time, and back.
    fn instants(&self, year: i32) -> Option<(i64, i64)> {
        let (summer, begins, ends) = self.summer?;
        Some((
            begins.on(year)?.and_utc().timestamp() - i64::from(self.standard),
            ends.on(year)?.and_utc().timestamp() - i64::from(summer),
        ))
    }

    pub(super) fn offset(&self, at: i64) -> i32 {
        let year = year_of(at.saturating_add(i64::from(self.standard)));
        let (Some((summer, ..)), Some((begins, ends))) = (self.summer, self.instants(year)) else {
            return self.standard;
        };
        let in_summer = if begins < ends {
            (begins..ends).contains(&at)
        } else {
            !(ends..begins).contains(&at)
        };
        if in_summer { summer } else { self.standard }
    }

    /// Whether `tz` keeps these rules in `year`. An hour's difference in
    /// when a change happens is let pass (Windows writes midnight as
    /// 23:59:59).
    fn hold(&self, tz: Tz, year: i32) -> bool {
        let (start, end) = (new_year(year), new_year(year + 1));
        let changes = self
            .instants(year)
            .map(|(begins, ends)| [begins, ends])
            .unwrap_or_default();
        let near = |at: i64| {
            self.summer.is_some() && changes.iter().any(|change| (change - at).abs() < 3700)
        };
        // Half a year apart first: that rules most zones out.
        let agree = |at: i64| near(at) || offset(tz, at) == self.offset(at);
        if !agree(start) || !agree(start + 182 * DAY) {
            return false;
        }
        (start..end).step_by(7 * DAY as usize).all(agree)
            && (self.summer.is_none()
                || changes
                    .iter()
                    .all(|change| agree(change - 3700) && agree(change + 3700)))
    }

    /// The zone with these rules this year or in the year of `start`:
    /// `preferred` when it fits, else the best known.
    pub(super) fn zone(&self, start: i64, this_year: i32, preferred: Option<Tz>) -> Option<Tz> {
        let year = year_of(start).clamp(1970, 2090);
        let mut years = vec![this_year.clamp(1970, 2090)];
        if !years.contains(&year) {
            years.push(year);
        }
        years.into_iter().find_map(|year| {
            preferred
                .into_iter()
                .chain(COMMON.iter().copied())
                .chain(chrono_tz::TZ_VARIANTS.iter().copied())
                .find(|tz| self.hold(*tz, year))
        })
    }

    pub(super) fn blob(&self) -> String {
        let mut out = [0u8; BLOB_BYTES];
        out[..4].copy_from_slice(&(-self.standard / 60).to_le_bytes());
        if let Some((summer, begins, ends)) = &self.summer {
            write_change(&mut out[68..84], ends);
            write_change(&mut out[152..168], begins);
            out[168..].copy_from_slice(&((self.standard - summer) / 60).to_le_bytes());
        }
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    /// The rules in a device's blob, unless it makes no sense.
    pub(super) fn from_blob(blob: &str) -> Option<Rules> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(blob.trim())
            .ok()?;
        if blob.len() < BLOB_BYTES {
            return None;
        }
        let long = |at: usize| {
            i64::from(i32::from_le_bytes([
                blob[at],
                blob[at + 1],
                blob[at + 2],
                blob[at + 3],
            ]))
        };
        let east = |bias: i64| {
            let minutes = -(long(0) + bias);
            let minutes = i32::try_from(minutes).ok()?;
            (-24 * 60..=24 * 60)
                .contains(&minutes)
                .then(|| minutes * 60)
        };
        let standard = east(long(84))?;
        let (Some(ends), Some(begins)) = (read_change(&blob[68..84]), read_change(&blob[152..168]))
        else {
            return Some(Rules {
                standard,
                summer: None,
            });
        };
        let summer = east(long(168))?;
        Some(match summer.cmp(&standard) {
            std::cmp::Ordering::Equal => Rules {
                standard,
                summer: None,
            },
            std::cmp::Ordering::Greater => Rules {
                standard,
                summer: Some((summer, begins, ends)),
            },
            std::cmp::Ordering::Less => Rules {
                standard: summer,
                summer: Some((standard, ends, begins)),
            },
        })
    }

    /// The rules a VTIMEZONE describes, by its newest observances.
    fn from_vtimezone(zone: &Component) -> Option<Rules> {
        let newest = |kind: &str| {
            zone.components
                .iter()
                .filter(|c| c.name == kind)
                .filter_map(|c| {
                    let start = c.property("DTSTART")?.value.trim().to_string();
                    let start = NaiveDateTime::parse_from_str(&start, "%Y%m%dT%H%M%S").ok()?;
                    Some((
                        start,
                        read_offset(&c.property("TZOFFSETTO")?.value)?,
                        observance(c, start),
                    ))
                })
                .max_by_key(|(start, ..)| *start)
        };
        let (_, standard, ends) = newest("STANDARD")?;
        let fixed = Rules {
            standard,
            summer: None,
        };
        let Some((_, summer, begins)) = newest("DAYLIGHT") else {
            return Some(fixed);
        };
        match (begins, ends) {
            (Some(begins), Some(ends)) if summer > standard => Some(Rules {
                standard,
                summer: Some((summer, begins, ends)),
            }),
            _ => Some(fixed),
        }
    }
}

/// The UTC offsets a device's blob names (standard, then daylight time),
/// whether or not it says when they change.
pub(super) fn offsets(blob: &str) -> Vec<i64> {
    let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(blob.trim()) else {
        return Vec::new();
    };
    if blob.len() < BLOB_BYTES {
        return Vec::new();
    }
    let long = |at: usize| {
        i64::from(i32::from_le_bytes([
            blob[at],
            blob[at + 1],
            blob[at + 2],
            blob[at + 3],
        ]))
    };
    vec![-(long(0) + long(84)) * 60, -(long(0) + long(168)) * 60]
}

/// A SYSTEMTIME (year, month, weekday, day, hour, minute, second,
/// milliseconds), its year left out so that it recurs.
fn write_change(out: &mut [u8], change: &Change) {
    let (weekday, day) = match change.week {
        0 => (0, change.day),
        week => (change.day, week),
    };
    let fields = [
        0,
        change.month,
        weekday,
        day,
        change.time / 3600,
        change.time / 60 % 60,
        change.time % 60,
        0,
    ];
    for (at, field) in fields.into_iter().enumerate() {
        out[at * 2..at * 2 + 2].copy_from_slice(&(field as u16).to_le_bytes());
    }
}

fn read_change(from: &[u8]) -> Option<Change> {
    let field = |at: usize| u32::from(u16::from_le_bytes([from[at * 2], from[at * 2 + 1]]));
    let (year, month, weekday, day) = (field(0), field(1), field(2), field(3));
    let (hour, minute, second) = (field(4), field(5), field(6));
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 || weekday > 6 {
        return None;
    }
    let time = hour * 3600 + minute * 60 + second;
    let (week, day) = match year {
        0 if (1..=5).contains(&day) => (day, weekday),
        // One year's date.
        1.. if (1..=28).contains(&day) => ((day - 1) / 7 + 1, weekday),
        1.. if (29..=31).contains(&day) => (5, weekday),
        _ => return None,
    };
    Some(Change {
        month,
        week,
        day,
        time,
    })
}

/// A UTC offset (`+0100`, `-033000`) in seconds.
fn read_offset(value: &str) -> Option<i32> {
    let value = value.trim();
    let (sign, digits) = match value.strip_prefix('-') {
        Some(digits) => (-1, digits),
        None => (1, value.strip_prefix('+').unwrap_or(value)),
    };
    if !matches!(digits.len(), 4 | 6) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |at: usize| digits.get(at..at + 2).map_or(0, |d| d.parse().unwrap_or(0));
    Some(sign * (part(0) * 3600 + part(2) * 60 + part(4)))
}

/// When a STANDARD or DAYLIGHT observance begins each year.
fn observance(component: &Component, start: NaiveDateTime) -> Option<Change> {
    let rule = component
        .property("RRULE")?
        .value
        .trim()
        .to_ascii_uppercase();
    let part = |name: &str| {
        rule.split(';')
            .filter_map(|part| part.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    };
    let month = match part("BYMONTH") {
        Some(month) => month.parse().ok().filter(|m| (1..=12).contains(m))?,
        None => start.month(),
    };
    let time = start.num_seconds_from_midnight();
    let Some(by_day) = part("BYDAY") else {
        return Some(Change {
            month,
            week: 0,
            day: start.day(),
            time,
        });
    };
    let split = by_day.len().checked_sub(2)?;
    let day = weekday_number(by_day.get(split..)?)?;
    let week = match by_day.get(..split)? {
        "-1" => 5,
        // `BYDAY=SU;BYMONTHDAY=8,9,...`: the first Sunday from the 8th.
        "" => {
            let first: u32 = part("BYMONTHDAY")?.split(',').next()?.parse().ok()?;
            (first.checked_sub(1)? / 7 + 1).min(5)
        }
        nth => nth
            .trim_start_matches('+')
            .parse()
            .ok()
            .filter(|n| (1..=5).contains(n))?,
    };
    Some(Change {
        month,
        week,
        day,
        time,
    })
}

/// `SU` is 0.
pub(super) fn weekday_number(day: &str) -> Option<u32> {
    ["SU", "MO", "TU", "WE", "TH", "FR", "SA"]
        .iter()
        .position(|known| *known == day)
        .map(|index| index as u32)
}

/// The IANA zone a TZID names, also behind a vendor's prefix
/// (`/freeassociation.sourceforge.net/Europe/Berlin`).
pub(super) fn named(tzid: &str) -> Option<Tz> {
    let mut rest = tzid.trim().trim_matches('/');
    loop {
        if let Ok(tz) = rest.parse::<Tz>() {
            return Some(tz);
        }
        rest = rest.split_once('/')?.1;
    }
}

/// The zones `calendar` describes under names of its own, such as Outlook's,
/// each with the IANA zone it means.
fn own_names(calendar: &Component) -> Vec<(String, &'static str)> {
    let mut names = Vec::new();
    for zone in calendar.components.iter().filter(|c| c.name == "VTIMEZONE") {
        let Some(tzid) = zone.property("TZID").map(|p| p.value.trim().to_string()) else {
            continue;
        };
        if tzid.parse::<Tz>().is_ok() {
            continue;
        }
        let now = chrono::Utc::now();
        let found = named(&tzid)
            .or_else(|| named(&zone.property("X-LIC-LOCATION")?.value))
            .or_else(|| Rules::from_vtimezone(zone)?.zone(now.timestamp(), now.year(), None));
        if let Some(tz) = found {
            names.push((tzid, tz.name()));
        }
    }
    names
}

/// Name the IANA zone wherever a calendar uses a TZID of its own
/// (Outlook's "W. Europe Standard Time"), found by what the VTIMEZONE says.
/// The rest of rMail reads only IANA names. Zones that match none stay.
pub(super) fn name_zones(calendar: &mut Component) {
    let names = own_names(calendar);
    rename(calendar, &names);
}

/// Name the zones of `before` as `after`, a later version of it, does where
/// that has replaced a name by the IANA one (see [`name_zones`]), so that
/// comparing the two shows only what changed.
pub(crate) fn follow_names(before: &mut Component, after: &Component) {
    let mut names = own_names(before);
    if names.is_empty() {
        return;
    }
    let used: BTreeSet<&str> = after
        .components
        .iter()
        .filter(|component| component.name != "VTIMEZONE")
        .flat_map(|component| &component.properties)
        .filter_map(|property| property.param("TZID"))
        .map(str::trim)
        .collect();
    names.retain(|(own, name)| used.contains(name) && !used.contains(own.as_str()));
    rename(before, &names);
}

fn rename(calendar: &mut Component, names: &[(String, &'static str)]) {
    for component in &mut calendar.components {
        if component.name == "VTIMEZONE" {
            continue;
        }
        for property in &mut component.properties {
            let name = property.param("TZID").and_then(|tzid| {
                names
                    .iter()
                    .find(|(known, _)| known == tzid.trim())
                    .map(|(_, name)| *name)
            });
            if let Some(name) = name {
                property.set_param("TZID", Some(name));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> i64 {
        NaiveDateTime::parse_from_str(text, "%Y%m%dT%H%M%SZ")
            .unwrap()
            .and_utc()
            .timestamp()
    }

    /// A blob as phones read it, checked against the zone hour by hour.
    fn agrees(tz: Tz, year: i32) {
        let rules = Rules::of(tz, at(&format!("{year}0615T120000Z")), year);
        let read = Rules::from_blob(&rules.blob()).unwrap();
        assert_eq!(read, rules, "{tz}");
        for hour in 0..365 * 24 {
            let at = new_year(year) + hour * 3600;
            assert_eq!(read.offset(at), offset(tz, at), "{tz} at {at}");
        }
    }

    #[test]
    fn blobs_say_when_the_clocks_change_in_both_hemispheres() {
        for tz in [
            Tz::Europe__Copenhagen,
            Tz::Europe__London,
            Tz::Europe__Dublin,
            Tz::America__New_York,
            Tz::America__St_Johns,
            Tz::America__Santiago,
            Tz::Australia__Sydney,
            Tz::Australia__Lord_Howe,
            Tz::Pacific__Auckland,
            Tz::Asia__Kolkata,
            Tz::Asia__Jerusalem,
            Tz::UTC,
        ] {
            for year in 2025..2029 {
                agrees(tz, year);
            }
        }
        let blob = base64::engine::general_purpose::STANDARD
            .decode(Rules::of(Tz::Europe__Copenhagen, at("20260601T000000Z"), 2026).blob())
            .unwrap();
        assert_eq!(blob.len(), 172);
        assert_eq!(blob[..4], (-60i32).to_le_bytes());
        // Last Sunday of October, 03:00; last Sunday of March, 02:00.
        assert_eq!(
            blob[68..84],
            [0, 0, 10, 0, 0, 0, 5, 0, 3, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            blob[152..168],
            [0, 0, 3, 0, 0, 0, 5, 0, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(blob[168..], (-60i32).to_le_bytes());
    }

    #[test]
    fn a_series_keeps_its_start_when_the_rules_have_changed_since() {
        // US summer time began in April until 2006, and does in March now.
        let march = at("20050321T140000Z");
        let old = Rules::of(Tz::America__New_York, march, 2026);
        assert_eq!(old.offset(march), -5 * 3600);
        let june = at("20050615T130000Z");
        assert_eq!(
            Rules::of(Tz::America__New_York, june, 2026),
            rules_in(Tz::America__New_York, 2026)
        );
    }

    #[test]
    fn zones_are_found_by_their_rules() {
        let start = at("20260601T000000Z");
        for (tz, preferred, expected) in [
            (Tz::Europe__Copenhagen, None, Tz::Europe__Berlin),
            (
                Tz::Europe__Copenhagen,
                Some(Tz::Europe__Copenhagen),
                Tz::Europe__Copenhagen,
            ),
            (
                Tz::Europe__Copenhagen,
                Some(Tz::Asia__Tokyo),
                Tz::Europe__Berlin,
            ),
            (Tz::Australia__Hobart, None, Tz::Australia__Sydney),
            (Tz::America__Toronto, None, Tz::America__New_York),
            (Tz::Asia__Kathmandu, None, Tz::Asia__Kathmandu),
            (Tz::UTC, None, Tz::UTC),
        ] {
            let rules = Rules::from_blob(&Rules::of(tz, start, 2026).blob()).unwrap();
            let found = rules.zone(start, 2026, preferred).unwrap();
            assert_eq!(rules_in(found, 2026), rules_in(expected, 2026), "{tz}");
            if tz != Tz::Asia__Kathmandu {
                assert_eq!(found, expected);
            }
        }
    }

    #[test]
    fn nonsense_blobs_are_refused_or_read_as_far_as_they_go() {
        let encode = |blob: &[u8]| base64::engine::general_purpose::STANDARD.encode(blob);
        assert_eq!(Rules::from_blob("not base64!"), None);
        assert_eq!(Rules::from_blob(&encode(&[0; 171])), None);
        assert_eq!(
            Rules::from_blob(&encode(&[0xFF; 172])).unwrap().summer,
            None
        );
        let mut far = [0u8; 172];
        far[..4].copy_from_slice(&i32::MIN.to_le_bytes());
        assert_eq!(Rules::from_blob(&encode(&far)), None);
        // No zone is 23 minutes and 17 hours ahead.
        let mut odd = [0u8; 172];
        odd[..4].copy_from_slice(&(-1043i32).to_le_bytes());
        let odd = Rules::from_blob(&encode(&odd)).unwrap();
        assert_eq!(odd.zone(0, 2026, None), None);
    }

    #[test]
    fn outlooks_zone_names_are_read_from_their_vtimezone() {
        let mut calendar = rmail_common::dav::text::parse(
            "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\n\
             BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10\r\nEND:STANDARD\r\n\
             BEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=3\r\nEND:DAYLIGHT\r\n\
             END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:o\r\nDTSTART;TZID=W. Europe Standard Time:20260706T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        )
        .unwrap();
        name_zones(&mut calendar);
        assert_eq!(
            calendar.components[1]
                .property("DTSTART")
                .unwrap()
                .param("TZID"),
            Some("Europe/Berlin")
        );
        assert_eq!(
            named("/freeassociation.sourceforge.net/Europe/Copenhagen"),
            Some(Tz::Europe__Copenhagen)
        );
        assert_eq!(named("Custom"), None);
    }
}
