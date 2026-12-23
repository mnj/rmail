//! A repeating event as a whole: when its occurrences are, and what has to
//! happen to the deleted, changed and extra ones when the series changes.
//! For every editor that writes the series itself (webmail, JMAP, phones);
//! CalDAV clients send the whole object.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, TimeDelta, TimeZone};
use chrono_tz::Tz;
use rmail_common::dav::recur;
use rmail_common::dav::text::{Component, Property};

use crate::api::events;

/// When an event starts, on the clock of its zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Start {
    pub(crate) at: i64,
    pub(crate) local: NaiveDateTime,
    pub(crate) tz: Tz,
    pub(crate) all_day: bool,
}

impl Start {
    pub(crate) fn new(at: i64, tz: Tz, all_day: bool) -> Option<Start> {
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
    pub(crate) fn on(&self, date: NaiveDate) -> i64 {
        instant(self.tz, date.and_time(self.local.time()))
    }

    /// The last day a series ending at `until` may start an occurrence on.
    pub(crate) fn last_day(&self, until: i64) -> Option<NaiveDate> {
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
    pub(crate) fn until(&self, date: NaiveDate) -> String {
        if self.all_day {
            date.format("%Y%m%d").to_string()
        } else {
            recur::utc_text(self.on(date))
        }
    }

    pub(crate) fn weekday(&self) -> u32 {
        self.local.weekday().num_days_from_sunday()
    }

    /// The day of the occurrence at `at`, or `None` when it is not at the
    /// time of day of the series. The clocks may skip that time on its day.
    fn date(&self, at: i64) -> Option<NaiveDate> {
        let date = DateTime::from_timestamp(at, 0)?
            .with_timezone(&self.tz)
            .date_naive();
        (self.on(date) == at).then_some(date)
    }
}

/// Local time as an instant; one that the clocks skip counts from an hour
/// on, as in `recur`.
pub(crate) fn instant(tz: Tz, local: NaiveDateTime) -> i64 {
    tz.from_local_datetime(&local)
        .earliest()
        .or_else(|| {
            tz.from_local_datetime(&(local + chrono::Duration::hours(1)))
                .earliest()
        })
        .map_or_else(|| local.and_utc().timestamp(), |time| time.timestamp())
}

/// The occurrences the series has by its rule and extra dates, deleted
/// ones included.
pub(crate) fn starts_of(master: &Component, from: i64, until: i64) -> Vec<i64> {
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

/// Every date in a property that may list several (EXDATE).
pub(crate) fn dates(property: &Property) -> Vec<(String, i64)> {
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

pub(crate) fn zone_of(event: &Component) -> Tz {
    event
        .property("DTSTART")
        .and_then(|start| start.param("TZID"))
        .and_then(|tzid| tzid.trim().trim_start_matches('/').parse().ok())
        .unwrap_or(Tz::UTC)
}

pub(crate) fn start_of(event: &Component) -> Option<Start> {
    let property = event.property("DTSTART")?;
    Start::new(
        recur::instant(property)?,
        zone_of(event),
        events::is_date(property),
    )
}

pub(crate) fn span(event: &Component) -> Option<(i64, i64, bool)> {
    let mut alone = Component::new("VCALENDAR");
    alone.components.push(event.clone());
    let fields = events::fields_of(&alone, None)?;
    Some((fields.start, fields.end, fields.all_day))
}

pub(crate) fn date_property(name: &str, at: i64, start: &Start) -> Property {
    events::time_property(name, at, start.all_day, start.tz.name())
}

pub(crate) fn set_times(event: &mut Component, start: i64, end: i64, all_day: bool, tz: Tz) {
    event
        .properties
        .retain(|p| !matches!(p.name.as_str(), "DTSTART" | "DTEND" | "DURATION"));
    for (name, at) in [("DTSTART", start), ("DTEND", end)] {
        event
            .properties
            .push(events::time_property(name, at, all_day, tz.name()));
    }
}

/// Bring the rest of a series along after a change to its start, length,
/// rule or texts: `calendar` is `old` with the new master event in it. What
/// belongs to single occurrences (deleted and changed ones, extra dates)
/// is stored by their time, so without this the deleted ones come back and
/// the changed ones show twice.
pub(crate) fn follow(old: &Component, calendar: &mut Component) {
    let series = |calendar: &Component| {
        events::master(calendar)
            .filter(|master| master.property("RECURRENCE-ID").is_none())
            .and_then(|master| Some((master.clone(), start_of(master)?)))
    };
    let (Some((old, was)), Some((mut new, start))) = (series(old), series(calendar)) else {
        return;
    };
    let rule = |master: &Component| master.property("RRULE").map(|rule| rule.value.clone());
    let (old_rule, new_rule) = (rule(&old), rule(&new));
    if new_rule.is_none() && old_rule.is_some() {
        end_series(calendar);
        return;
    }
    if new_rule.is_none() && new.property("RDATE").is_none() {
        return;
    }
    let same_rule = old_rule == new_rule;
    if same_rule
        && was != start
        && let Some(master) = events::master_mut(calendar)
    {
        move_until(master, &was, &start);
        new = master.clone();
    }
    follow_series(calendar, (&old, &was), (&new, &start), !same_rule);
}

/// Leave the one event of a series that no longer repeats.
pub(crate) fn end_series(calendar: &mut Component) {
    if let Some(master) = events::master_mut(calendar) {
        master
            .properties
            .retain(|p| !matches!(p.name.as_str(), "RRULE" | "RDATE" | "EXDATE" | "EXRULE"));
    }
    calendar
        .components
        .retain(|c| c.property("RECURRENCE-ID").is_none());
}

/// Keep a repeat ending on the same day when the event moves: UNTIL is a
/// time, before which a later start would lose the last occurrence.
pub(crate) fn move_until(master: &mut Component, was: &Start, start: &Start) {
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

/// Bring the exceptions and extra dates of a series along with a change to
/// the series: they keep their day and follow its time of day, or move by
/// as many days when it only has occurrences there; those of occurrences it
/// no longer has go. Texts and times they shared with the series follow it.
/// Returns where each changed occurrence was, by where it is now.
pub(crate) fn follow_series(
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
    let extra = |property: &Property| property.name == "RDATE";
    if moved
        && new.properties.iter().any(extra)
        && let Some(master) = events::master_mut(calendar)
    {
        master.properties = master
            .properties
            .iter()
            .flat_map(|property| {
                if extra(property) {
                    move_extra_dates(property, was, start)
                } else {
                    vec![property.clone()]
                }
            })
            .collect();
    }
    if moved || new_rule {
        let places = |at: i64| places(at, was, start, !new_rule);
        let deleted: Vec<i64> = new
            .properties_named("EXDATE")
            .flat_map(dates)
            .map(|(_, at)| at)
            .collect();
        let changed = calendar
            .components
            .iter()
            .filter_map(|c| c.property("RECURRENCE-ID").and_then(recur::instant));
        let wanted: Vec<i64> = deleted
            .iter()
            .copied()
            .chain(changed)
            .flat_map(places)
            .collect();
        let real = Real::new(
            events::master(calendar).unwrap_or(new),
            wanted.iter().copied(),
        );
        let place = |at: i64| places(at).into_iter().find(|at| real.has(*at));
        if let Some(master) = events::master_mut(calendar) {
            master.properties.retain(|p| p.name != "EXDATE");
            let gone: BTreeSet<i64> = deleted.into_iter().filter_map(place).collect();
            for at in gone {
                master.properties.push(date_property("EXDATE", at, start));
            }
        }
        calendar.components.retain_mut(|component| {
            let Some(before) = component.property("RECURRENCE-ID").and_then(recur::instant) else {
                return true;
            };
            let Some(at) = place(before).filter(|at| !placed.contains_key(at)) else {
                return false;
            };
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

/// Where the occurrence at `at` of a series that started at `was` may be
/// now that it starts at `start`, the likeliest first.
fn places(at: i64, was: &Start, start: &Start, same_rule: bool) -> Vec<i64> {
    let Some(date) = was.date(at) else {
        return vec![at];
    };
    let on = |date: NaiveDate| start.on(date);
    let ahead = start.local.date() - was.local.date();
    // Exceptions of another rule's days say nothing about this one's.
    let shifted = date.checked_add_signed(ahead).filter(|_| same_rule);
    let mut places = if was.at == start.at {
        // Only the zone or the length changed.
        [Some(at), shifted.map(on), Some(on(date))]
    } else {
        [Some(on(date)), shifted.map(on), None]
    }
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    places.dedup();
    places
}

/// An RDATE of a series that moved: the dates at the time of day of the
/// series follow it, others (and periods) stay.
fn move_extra_dates(property: &Property, was: &Start, start: &Start) -> Vec<Property> {
    property
        .value
        .split(',')
        .map(|value| {
            let one = Property {
                value: value.trim().to_string(),
                ..property.clone()
            };
            match recur::instant(&one).and_then(|at| was.date(at)) {
                Some(date) => {
                    // In another zone the same moment may be another day.
                    let ahead = if was.at == start.at {
                        start.local.date() - was.local.date()
                    } else {
                        TimeDelta::zero()
                    };
                    let date = date.checked_add_signed(ahead).unwrap_or(date);
                    date_property("RDATE", start.on(date), start)
                }
                None => one,
            }
        })
        .collect()
}

/// Which starts are occurrences of a series.
pub(crate) struct Real {
    starts: BTreeSet<i64>,
    /// Past this one they were not all worked out.
    known_until: Option<i64>,
}

impl Real {
    pub(crate) fn new(master: &Component, wanted: impl Iterator<Item = i64> + Clone) -> Real {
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

    pub(crate) fn has(&self, at: i64) -> bool {
        self.starts.contains(&at) || self.known_until.is_some_and(|known| at > known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmail_common::dav::text;

    const ME: &str = "user@example.test";

    /// `calendar` after an editor made it start at `start` for an hour.
    fn moved(calendar: &Component, start: &str, zone: &str) -> Component {
        let mut property = Property::new("DTSTART", start);
        property.set_param("TZID", Some(zone));
        let start = recur::instant(&property).unwrap();
        let mut fields = events::fields_of(calendar, Some(ME)).unwrap();
        (fields.start, fields.end) = (start, start + 3600);
        fields.timezone = zone.to_string();
        edited(calendar, &fields)
    }

    fn edited(calendar: &Component, fields: &events::EventFields) -> Component {
        let mut now = events::calendar_with(Some(calendar), fields, "e", ME, &Default::default());
        follow(calendar, &mut now);
        now
    }

    /// Local starts in Copenhagen, with the title.
    fn shown(calendar: &Component) -> Vec<String> {
        recur::occurrences(calendar, 1_700_000_000, 1_900_000_000)
            .into_iter()
            .map(|occurrence| {
                let start = DateTime::from_timestamp(occurrence.start, 0)
                    .unwrap()
                    .with_timezone(&Tz::Europe__Copenhagen);
                let title = events::text_of(&calendar.components[occurrence.component], "SUMMARY");
                format!("{} {title}", start.format("%m-%d %H:%M"))
            })
            .collect()
    }

    /// Four Tuesdays at nine: the second deleted, the third called "Demo";
    /// and an extra Saturday that has a changed version, too.
    fn series() -> Component {
        const ZONE: &str = "TZID=Europe/Copenhagen";
        let occurrence = |day: &str, title: &str| {
            format!(
                "BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;{ZONE}:{day}T090000\r\nDTSTART;{ZONE}:{day}T090000\r\n\
                 DTEND;{ZONE}:{day}T100000\r\nSUMMARY:{title}\r\nEND:VEVENT\r\n"
            )
        };
        text::parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTART;{ZONE}:20261020T090000\r\n\
             DTEND;{ZONE}:20261020T100000\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE;{ZONE}:20261027T090000\r\n\
             RDATE;{ZONE}:20261031T090000,20261101T200000\r\nSUMMARY:Plan\r\nEND:VEVENT\r\n{}{}END:VCALENDAR\r\n",
            occurrence("20261103", "Demo"),
            occurrence("20261031", "Plan"),
        ))
        .unwrap()
    }

    #[test]
    fn exceptions_and_extra_dates_move_with_their_series() {
        let before = series();
        let as_it_was = [
            "10-20 09:00 Plan",
            "10-31 09:00 Plan",
            "11-01 20:00 Plan",
            "11-03 09:00 Demo",
            "11-10 09:00 Plan",
        ];
        assert_eq!(shown(&before), as_it_was);
        let later = moved(&before, "20261020T103000", "Europe/Copenhagen");
        assert_eq!(
            shown(&later),
            [
                "10-20 10:30 Plan",
                "10-31 10:30 Plan",
                "11-01 20:00 Plan",
                "11-03 10:30 Demo",
                "11-10 10:30 Plan",
            ]
        );
        assert_eq!(later.components.len(), 3);
        let back = moved(&later, "20261020T090000", "Europe/Copenhagen");
        assert_eq!(shown(&back), as_it_was);
        // To Wednesdays. The extra days stay the days they are.
        assert_eq!(
            shown(&moved(&before, "20261021T090000", "Europe/Copenhagen")),
            [
                "10-21 09:00 Plan",
                "10-31 09:00 Plan",
                "11-01 20:00 Plan",
                "11-04 09:00 Demo",
                "11-11 09:00 Plan",
            ]
        );
        // Another zone, in which it is the evening before; it keeps the time
        // of day there when the clocks change in Copenhagen.
        assert_eq!(
            shown(&moved(&before, "20261019T210000", "Pacific/Honolulu")),
            [
                "10-20 09:00 Plan",
                "10-31 08:00 Plan",
                "11-01 20:00 Plan",
                "11-03 08:00 Demo",
                "11-10 08:00 Plan",
            ]
        );

        let mut fields = events::fields_of(&before, Some(ME)).unwrap();
        fields.summary = "Review".into();
        let renamed = shown(&edited(&before, &fields));
        assert_eq!(renamed[1], "10-31 09:00 Review");
        assert_eq!(renamed[3], "11-03 09:00 Demo");
        fields.repeat = "none".into();
        assert_eq!(shown(&edited(&before, &fields)), ["10-20 09:00 Review"]);
    }

    #[test]
    fn an_exception_comes_back_from_a_time_the_clocks_skip() {
        // The clocks go from two to three on 28 March 2027.
        let before = text::parse(
            &"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTART;Z:20270314T013000\r\nDTEND;Z:20270314T023000\r\n\
              RRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE;Z:20270321T013000\r\nSUMMARY:Backup\r\nEND:VEVENT\r\n\
              BEGIN:VEVENT\r\nUID:e\r\nRECURRENCE-ID;Z:20270328T013000\r\nDTSTART;Z:20270328T013000\r\n\
              DTEND;Z:20270328T033000\r\nSUMMARY:Check\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
                .replace(";Z:", ";TZID=Europe/Copenhagen:"),
        )
        .unwrap();
        let skipped = moved(&before, "20270314T023000", "Europe/Copenhagen");
        assert_eq!(shown(&skipped).len(), 3, "{:?}", shown(&skipped));
        let back = moved(&skipped, "20270314T013000", "Europe/Copenhagen");
        assert_eq!(
            shown(&back),
            [
                "03-14 01:30 Backup",
                "03-28 01:30 Check",
                "04-04 01:30 Backup"
            ]
        );
    }
}
