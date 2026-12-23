//! Dates and intervals ([MS-WMIO] 2.3.1), as the types of the standard library.

use core::ops::Range;
use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;
/// 0001-01-01 and 10000-01-01 at midnight UTC, in microseconds since 1970: a date is between them once in UTC.
const UTC_RANGE: Range<i64> = -62_135_596_800 * MICROS_PER_SECOND..253_402_300_800 * MICROS_PER_SECOND;
/// UTC+14 and UTC-14.
const MAX_OFFSET_MINUTES: i16 = 14 * 60;

/// The value of a CIM `datetime`: a point in time or an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CimDateTime {
    Timestamp(Timestamp),
    Interval(Duration),
}

/// A point in time, with the UTC offset that the server gave it. Two are equal when both parts are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp {
    unix_micros: i64,
    offset_minutes: i16,
}

impl Timestamp {
    /// The microseconds since 1970-01-01 00:00 UTC; negative before.
    pub fn unix_micros(self) -> i64 {
        self.unix_micros
    }

    /// The minutes that the local time of the server is ahead of UTC; negative when it is behind.
    pub fn offset_minutes(self) -> i16 {
        self.offset_minutes
    }

    /// The same instant; `None` when this platform cannot hold it (Windows: before 1601).
    pub fn to_system_time(self) -> Option<SystemTime> {
        let distance = Duration::from_micros(self.unix_micros.unsigned_abs());
        if self.unix_micros < 0 {
            UNIX_EPOCH.checked_sub(distance)
        } else {
            UNIX_EPOCH.checked_add(distance)
        }
    }
}

impl CimDateTime {
    /// Reads a date (`20261220084529.557429-300`: the offset is in minutes) or an interval (`00000001020304.000005:000`, or
    /// `P1DT2H3M4.000005S` as WinRM writes it). `None` when it is neither, or incomplete (with asterisks).
    pub fn parse(text: &str) -> Option<Self> {
        if let Some(duration) = text.strip_prefix('P') {
            return parse_duration(duration).map(Self::Interval);
        }
        let bytes = text.as_bytes();
        if bytes.len() != 25 || bytes[14] != b'.' {
            return None;
        }
        let field = |range| digits(&bytes[range]);
        let (hours, minutes, seconds) = (field(8..10)?, field(10..12)?, field(12..14)?);
        let (micros, offset) = (field(15..21)?, field(22..25)?);
        if hours > 23 || minutes > 59 || seconds > 59 {
            return None;
        }
        let time = hours * 3600 + minutes * 60 + seconds;
        let sign = match bytes[21] {
            b':' => {
                let interval = field(0..8)? * SECONDS_PER_DAY + time;
                let micros = u64::try_from(interval * MICROS_PER_SECOND + micros).ok()?;
                return Some(Self::Interval(Duration::from_micros(micros)));
            }
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let offset_minutes = i16::try_from(offset).ok().filter(|&o| o <= MAX_OFFSET_MINUTES)? * sign;
        let day = days_since_1970(field(0..4)?, field(4..6)?, field(6..8)?)?;
        let seconds = day * SECONDS_PER_DAY + time - i64::from(offset_minutes) * 60;
        let unix_micros = seconds * MICROS_PER_SECOND + micros;
        UTC_RANGE.contains(&unix_micros).then_some(Self::Timestamp(Timestamp {
            unix_micros,
            offset_minutes,
        }))
    }

    /// The point in time, if it is one.
    pub fn timestamp(self) -> Option<Timestamp> {
        match self {
            Self::Timestamp(timestamp) => Some(timestamp),
            Self::Interval(_) => None,
        }
    }

    /// The interval, if it is one.
    pub fn interval(self) -> Option<Duration> {
        match self {
            Self::Interval(interval) => Some(interval),
            Self::Timestamp(_) => None,
        }
    }
}

/// At most 15 ASCII digits.
fn digits(text: &[u8]) -> Option<i64> {
    if text.is_empty() || text.len() > 15 {
        return None;
    }
    text.iter().try_fold(0, |value, c| {
        c.is_ascii_digit().then(|| value * 10 + i64::from(c - b'0'))
    })
}

/// The days from 1970-01-01 to a date of the Gregorian calendar; `None` when there is no such date.
fn days_since_1970(year: i64, month: i64, day: i64) -> Option<i64> {
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let length = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if year < 1 || !(1..=length).contains(&day) {
        return None;
    }
    // Years that begin in March, so that the leap day is their last.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year / 4 - year / 100 + year / 400;
    Some(year * 365 + leap_days + (153 * month + 2) / 5 + day - 1 - 719_468)
}

/// What follows the `P` of an `xs:duration`. `None` when it is not valid, too long, or has years or months, whose length
/// varies.
fn parse_duration(mut text: &str) -> Option<Duration> {
    // The parts in order, those before the T first, and their seconds.
    const UNITS: [(char, u64); 6] = [('Y', 0), ('M', 0), ('D', 86_400), ('H', 3600), ('M', 60), ('S', 1)];
    let (mut next, mut is_time) = (0, false);
    let mut total = Duration::ZERO;
    if text.is_empty() {
        return None;
    }
    while !text.is_empty() {
        if let Some(time) = text.strip_prefix('T').filter(|t| !t.is_empty() && !is_time) {
            (next, is_time, text) = (3, true, time);
            continue;
        }
        let end = text.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (number, rest) = text.split_at(end);
        let mut rest = rest.chars();
        let letter = rest.next()?;
        text = rest.as_str();
        let units = &UNITS[next..if is_time { 6 } else { 3 }];
        let unit = next + units.iter().position(|(name, _)| *name == letter)?;
        next = unit + 1;

        let seconds = UNITS[unit].1;
        let (whole, fraction) = match number.split_once('.') {
            Some((whole, fraction)) if letter == 'S' && number.len() > 1 => (whole, fraction),
            Some(_) => return None,
            None if number.is_empty() => return None,
            None => (number, ""),
        };
        let count = u64::try_from(if whole.is_empty() { 0 } else { digits(whole.as_bytes())? }).ok()?;
        if seconds == 0 && count != 0 {
            return None;
        }
        let nanos = if fraction.is_empty() {
            0
        } else {
            digits(fraction.as_bytes())?;
            let nanos = fraction.bytes().chain(core::iter::repeat(b'0')).take(9);
            nanos.fold(0, |value, c| value * 10 + u32::from(c - b'0'))
        };
        total = total.checked_add(Duration::new(count.checked_mul(seconds)?, nanos))?;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(text: &str) -> i64 {
        CimDateTime::parse(text)
            .and_then(CimDateTime::timestamp)
            .unwrap_or_else(|| panic!("{text} is a date"))
            .unix_micros()
    }

    #[test]
    fn dates() {
        let date = CimDateTime::parse("20261220084529.557429-300")
            .unwrap()
            .timestamp()
            .unwrap();
        assert_eq!(
            (date.unix_micros(), date.offset_minutes()),
            (1_797_774_329_557_429, -300)
        );
        let expected = UNIX_EPOCH + Duration::from_micros(1_797_774_329_557_429);
        assert_eq!(date.to_system_time(), Some(expected));
        assert_eq!(micros("19700101000000.000000+000"), 0);
        assert_eq!(micros("19691231235959.999999+000"), -1);
        assert_eq!(micros("20240229000000.000000+000"), 1_709_164_800_000_000);
        assert_eq!(micros("20000229000000.000000+000"), 951_782_400_000_000);
        assert_eq!(micros("19700101053000.000000+330"), 0);
        assert_eq!(micros("00010101000000.000000+000"), UTC_RANGE.start);
        assert_eq!(micros("99991231235959.999999+000"), UTC_RANGE.end - 1);
        // The epoch of Windows, which it can hold.
        let epoch = CimDateTime::parse("16010101000000.000000+000")
            .unwrap()
            .timestamp()
            .unwrap();
        assert_eq!(
            epoch.to_system_time(),
            UNIX_EPOCH.checked_sub(Duration::from_secs(11_644_473_600))
        );
    }

    #[test]
    fn each_day_follows_the_one_before() {
        let mut expected = days_since_1970(1, 1, 1).unwrap();
        for year in 1..=2400 {
            for month in 1..=12 {
                for day in 1..=31 {
                    if let Some(days) = days_since_1970(year, month, day) {
                        assert_eq!(days, expected, "{year}-{month}-{day}");
                        expected += 1;
                    }
                }
            }
        }
    }

    #[test]
    fn intervals() {
        let interval = Duration::new(86_400 + 2 * 3600 + 3 * 60 + 4, 5000);
        for (text, expected) in [
            ("00000001020304.000005:000", interval),
            ("P1DT2H3M4.000005S", interval),
            ("P0Y0M1DT2H3M4.000005S", interval),
            (
                "99999999235959.999999:000",
                Duration::from_micros(8_639_999_999_999_999_999),
            ),
            ("PT0S", Duration::ZERO),
            ("PT.5S", Duration::from_millis(500)),
            ("PT5.S", Duration::from_secs(5)),
            ("PT72H", Duration::from_secs(3 * 86_400)),
            ("P2D", Duration::from_secs(2 * 86_400)),
        ] {
            assert_eq!(
                CimDateTime::parse(text).and_then(CimDateTime::interval),
                Some(expected),
                "{text}"
            );
        }
    }

    #[test]
    fn neither() {
        for text in [
            "",
            "20261220******.******+***",
            "20261320084529.557429-300",
            "20260001000000.000000+000",
            "20260100000000.000000+000",
            "00000101000000.000000+000",
            "20250229000000.000000+000",
            "19000229000000.000000+000",
            "20261220084529.557429-999",
            "20261220084529.557429 300",
            "20261220084529,557429-300",
            "20261220246060.000000+000",
            "00000001240000.000000:000",
            "00010101000000.000000+840",
            "99991231235959.000000-840",
            "2026122008452é.557429-30",
            "P",
            "PT",
            "P1",
            "P1H",
            "PT1D",
            "P1Y",
            "P1M",
            "P1DT",
            "PT1S1M",
            "PT1M1M",
            "PT1HT1M",
            "PT1.5M",
            "PT.S",
            "PT1.2.3S",
            "PT-1S",
            "P-1D",
            "PDT1S",
            "P1é",
            "P999999999999999D",
            "PT1234567890123456S",
        ] {
            assert_eq!(CimDateTime::parse(text), None, "{text}");
        }
    }
}
