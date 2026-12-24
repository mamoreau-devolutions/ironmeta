//! `xs:dateTime`.

use std::time::{Duration, SystemTime};

const DAY: i64 = 86_400;

/// The days from 1970-01-01 to a date of the Gregorian calendar.
fn days(year: i64, month: i64, day: i64) -> i64 {
    // Years that start in March, so that the leap day comes last.
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year - 719_468
}

fn date(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

/// A time without a zone is taken for UTC. `None` when it is not a time, or one that the system cannot have: servers write
/// the year 1 for "unknown".
pub(crate) fn parse(text: &str) -> Option<SystemTime> {
    fn number(text: &str, digits: usize) -> Option<i64> {
        (text.len() == digits && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse().ok())?
    }
    fn clock(text: &str) -> Option<i64> {
        let (hours, minutes) = text.split_once(':')?;
        let (hours, minutes) = (number(hours, 2)?, number(minutes, 2)?);
        (hours < 24 && minutes < 60).then_some(hours * 3600 + minutes * 60)
    }

    let (day, time) = text.trim().split_once('T')?;
    let mut parts = day.splitn(3, '-');
    let (year, month, day) = (
        number(parts.next()?, 4)?,
        number(parts.next()?, 2)?,
        number(parts.next()?, 2)?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || date(days(year, month, day)) != (year, month, day) {
        return None;
    }
    let (time, offset) = if let Some(time) = time.strip_suffix('Z') {
        (time, 0)
    } else if let Some((time, offset)) = time.split_once('+') {
        (time, clock(offset)?)
    } else if let Some((time, offset)) = time.split_once('-') {
        (time, -clock(offset)?)
    } else {
        (time, 0)
    };
    let (clock_part, seconds) = time.rsplit_once(':')?;
    let (seconds, fraction) = seconds.split_once('.').unwrap_or((seconds, "0"));
    let seconds = number(seconds, 2).filter(|s| *s < 60)?;
    if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos = fraction
        .bytes()
        .chain(core::iter::repeat(b'0'))
        .take(9)
        .fold(0_u32, |n, b| n * 10 + u32::from(b - b'0'));
    let total = days(year, month, day) * DAY + clock(clock_part)? + seconds - offset;
    let whole = Duration::from_secs(total.unsigned_abs());
    let time = if total < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(whole)?
    } else {
        SystemTime::UNIX_EPOCH.checked_add(whole)?
    };
    time.checked_add(Duration::from_nanos(nanos.into()))
}

/// In UTC, with the seven digits of Windows.
pub(crate) fn format(time: SystemTime) -> String {
    let (seconds, nanos) = match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => (i64::try_from(after.as_secs()).unwrap_or(i64::MAX), after.subsec_nanos()),
        Err(before) => {
            let before = before.duration();
            let seconds = -i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
            match before.subsec_nanos() {
                0 => (seconds, 0),
                nanos => (seconds - 1, 1_000_000_000 - nanos),
            }
        }
    };
    let (year, month, day) = date(seconds.div_euclid(DAY));
    let second = seconds.rem_euclid(DAY);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:07}Z",
        second / 3600,
        second / 60 % 60,
        second % 60,
        nanos / 100
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let time = parse("2011-06-17T19:03:31.5149404Z").unwrap();
        assert_eq!(
            time.duration_since(SystemTime::UNIX_EPOCH).unwrap(),
            Duration::new(1_308_337_411, 514_940_400)
        );
        assert_eq!(format(time), "2011-06-17T19:03:31.5149404Z");
        for (text, same) in [
            ("2000-02-29T00:00:00", "2000-02-29T00:00:00.0000000Z"),
            ("2010-01-01T01:30:00+02:00", "2009-12-31T23:30:00.0000000Z"),
            ("2010-01-01T01:30:00.25-02:00", "2010-01-01T03:30:00.2500000Z"),
            ("1969-12-31T23:59:59.5Z", "1969-12-31T23:59:59.5000000Z"),
        ] {
            assert_eq!(format(parse(text).unwrap()), same, "{text}");
        }
        for text in [
            "",
            "T",
            "2011-06-17",
            "2011-02-29T00:00:00Z",
            "2011-13-01T00:00:00Z",
            "2011-01-01T24:00:00Z",
            "2011-01-01T00:00:00.Z",
            "2011-01-01T00:00:0éZ",
            "20110-01-01T00:00:00Z",
            "2011-01-01T00:00:00+9",
            "2011-01-01T-1:00:00Z",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
        // The year 1, on systems that have it and on Windows, that does not.
        let _ = parse("0001-01-01T00:00:00");
    }
}
