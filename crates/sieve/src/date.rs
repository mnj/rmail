//! Dates and their parts (RFC 5260 sections 4 and 5).

use chrono::{DateTime, Datelike, FixedOffset, Local, NaiveDate, Timelike};
use rmail_common::jmap::mime;

/// The zone a date is looked at in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Zone {
    /// The server's, with the offset it had on that date.
    Local,
    /// The one the header gives.
    Original,
    Fixed(FixedOffset),
}

impl Zone {
    pub(crate) fn shift(self, date: DateTime<FixedOffset>) -> DateTime<FixedOffset> {
        match self {
            Self::Local => date.with_timezone(&Local).fixed_offset(),
            Self::Original => date,
            Self::Fixed(offset) => date.with_timezone(&offset),
        }
    }
}

/// `+hhmm` or `-hhmm`.
pub(crate) fn parse_offset(zone: &str) -> Option<FixedOffset> {
    let (sign, digits) = match zone.as_bytes() {
        [b'+', digits @ ..] => (1, digits),
        [b'-', digits @ ..] => (-1, digits),
        _ => return None,
    };
    if digits.len() != 4 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |two: &[u8]| i32::from(two[0] - b'0') * 10 + i32::from(two[1] - b'0');
    let (hours, minutes) = (number(&digits[..2]), number(&digits[2..]));
    if minutes > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (hours * 3600 + minutes * 60))
}

/// The date in a header value. Fields that say more put it after the last
/// semicolon, as Received does.
pub(crate) fn header_date(value: &str) -> Option<DateTime<FixedOffset>> {
    let value = value.rsplit_once(';').map_or(value, |(_, date)| date);
    // Far outside these years, changing the zone could overflow.
    mime::parse_date(value).filter(|date| (0..=9999).contains(&date.year()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatePart {
    Year,
    Month,
    Day,
    Date,
    Julian,
    Hour,
    Minute,
    Second,
    Time,
    Iso8601,
    Std11,
    Zone,
    Weekday,
}

impl DatePart {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "year" => Self::Year,
            "month" => Self::Month,
            "day" => Self::Day,
            "date" => Self::Date,
            "julian" => Self::Julian,
            "hour" => Self::Hour,
            "minute" => Self::Minute,
            "second" => Self::Second,
            "time" => Self::Time,
            "iso8601" => Self::Iso8601,
            "std11" => Self::Std11,
            "zone" => Self::Zone,
            "weekday" => Self::Weekday,
            _ => return None,
        })
    }

    pub(crate) fn of(self, date: &DateTime<FixedOffset>) -> String {
        let local = date.naive_local();
        // chrono keeps a leap second as 59 and a nanosecond past the second.
        let second = local.second() + local.nanosecond() / 1_000_000_000;
        let time = || format!("{:02}:{:02}:{second:02}", local.hour(), local.minute());
        let day = || {
            format!(
                "{:04}-{:02}-{:02}",
                local.year(),
                local.month(),
                local.day()
            )
        };
        let offset = |colon: &str| {
            let seconds = date.offset().local_minus_utc();
            let minutes = seconds.abs() / 60;
            format!(
                "{}{:02}{colon}{:02}",
                if seconds < 0 { '-' } else { '+' },
                minutes / 60,
                minutes % 60
            )
        };
        match self {
            Self::Year => format!("{:04}", local.year()),
            Self::Month => format!("{:02}", local.month()),
            Self::Day => format!("{:02}", local.day()),
            Self::Date => day(),
            // The Modified Julian Day: days since 17 November 1858.
            Self::Julian => {
                let epoch = NaiveDate::from_ymd_opt(1858, 11, 17).unwrap_or_default();
                (local.date() - epoch).num_days().to_string()
            }
            Self::Hour => format!("{:02}", local.hour()),
            Self::Minute => format!("{:02}", local.minute()),
            Self::Second => format!("{second:02}"),
            Self::Time => time(),
            Self::Iso8601 => format!("{}T{}{}", day(), time(), offset(":")),
            Self::Std11 => format!(
                "{}, {} {} {:04} {} {}",
                local.format("%a"),
                local.day(),
                local.format("%b"),
                local.year(),
                time(),
                offset("")
            ),
            Self::Zone => offset(""),
            Self::Weekday => local.weekday().num_days_from_sunday().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets() {
        let seconds = |zone: &str| parse_offset(zone).map(|offset| offset.local_minus_utc());
        assert_eq!(seconds("+0130"), Some(5400));
        assert_eq!(seconds("-0800"), Some(-28800));
        assert_eq!(seconds("-0000"), Some(0));
        for bad in [
            "", "+", "0100", "+100", "+01:00", "+0160", "+2400", "+9999", "UTC", "+01é",
        ] {
            assert_eq!(seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn leap_seconds_are_the_sixtieth() {
        let date = header_date("Sat, 31 Dec 2016 23:59:60 +0000").unwrap();
        assert_eq!(DatePart::Time.of(&date), "23:59:60");
        assert_eq!(DatePart::Second.of(&date), "60");
    }
}
