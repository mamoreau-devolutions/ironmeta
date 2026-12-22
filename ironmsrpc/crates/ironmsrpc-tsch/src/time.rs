//! The dates and durations of XML Schema.

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use ironmsrpc_core::DecodeError;

const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
/// The most that .NET takes, about 29,000 years.
const MAX_SECONDS: u64 = 922_337_203_685;
/// 14 hours.
const MAX_OFFSET: u16 = 14 * 60;

/// A date and time (`xs:dateTime`) of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskDateTime {
    /// From 1 to 9999.
    pub year: u16,
    /// From 1.
    pub month: u8,
    /// From 1.
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
    /// The minutes that the time is ahead of UTC, 0 for UTC. `None` is the local time of the server, which follows
    /// its daylight saving time.
    pub offset: Option<i16>,
}

impl TaskDateTime {
    /// A date in the local time of the server.
    pub const fn new(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Self {
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond: 0,
            offset: None,
        }
    }

    /// The same date and time of day, in UTC.
    #[must_use]
    pub const fn utc(self) -> Self {
        Self {
            offset: Some(0),
            ..self
        }
    }

    /// Whether the date exists.
    pub fn is_valid(&self) -> bool {
        (1..=9999).contains(&self.year)
            && (1..=12).contains(&self.month)
            && (1..=days_in_month(self.year, self.month)).contains(&self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
            && self.nanosecond < 1_000_000_000
            && self.offset.is_none_or(|o| o.unsigned_abs() <= MAX_OFFSET)
    }

    pub(crate) fn from_text(text: &str) -> Option<Self> {
        let mut c = Cursor(text);
        let year = c.digits(4)?;
        let month = c.after('-')?.digits(2)?;
        let day = c.after('-')?.digits(2)?;
        let hour = c.after('T')?.digits(2)?;
        let minute = c.after(':')?.digits(2)?;
        let second = c.after(':')?.digits(2)?;
        let nanosecond = if c.eat('.') { c.fraction()? } else { 0 };
        let offset = if c.0.is_empty() {
            None
        } else if c.eat('Z') {
            Some(0)
        } else {
            let west = c.eat('-');
            if !west && !c.eat('+') {
                return None;
            }
            let hours = c.digits(2)?;
            let minutes = c.after(':')?.digits(2)?;
            if minutes >= 60 {
                return None;
            }
            let offset = i16::try_from(hours * 60 + minutes).ok()?;
            Some(if west { -offset } else { offset })
        };
        let small = |n: u32| u8::try_from(n).ok();
        let mut date = Self {
            year: u16::try_from(year).ok()?,
            month: small(month)?,
            day: small(day)?,
            hour: small(hour)?,
            minute: small(minute)?,
            second: small(second)?,
            nanosecond,
            offset,
        };
        // The end of the day is the start of the next one.
        let end_of_day = (date.hour, date.minute, date.second, date.nanosecond) == (24, 0, 0, 0);
        if end_of_day {
            date.hour = 0;
        }
        if !c.0.is_empty() || !date.is_valid() {
            return None;
        }
        if end_of_day {
            date.next_day();
        }
        date.is_valid().then_some(date)
    }

    fn next_day(&mut self) {
        if self.day < days_in_month(self.year, self.month) {
            self.day += 1;
            return;
        }
        self.day = 1;
        if self.month < 12 {
            self.month += 1;
        } else {
            self.month = 1;
            self.year += 1;
        }
    }
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => 29,
        2 => 28,
        _ => 31,
    }
}

impl fmt::Display for TaskDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            fraction(self.nanosecond)
        )?;
        match self.offset {
            None => Ok(()),
            Some(0) => f.write_str("Z"),
            Some(offset) => {
                let sign = if offset < 0 { '-' } else { '+' };
                let offset = offset.unsigned_abs();
                write!(f, "{sign}{:02}:{:02}", offset / 60, offset % 60)
            }
        }
    }
}

impl FromStr for TaskDateTime {
    type Err = DecodeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_text(text).ok_or_else(|| DecodeError::invalid_field("TaskDateTime", "text", "it is not a date"))
    }
}

/// Reads an `xs:duration` that is not negative. Its months are 30 days and its years 365, as in .NET.
pub(crate) fn parse_duration(text: &str) -> Option<Duration> {
    let mut c = Cursor(text);
    c.after('P')?;
    let years = c.component('Y');
    let months = c.component('M');
    let days = c.component('D');
    let mut any = years.or(months).or(days).is_some();
    let (mut hours, mut minutes, mut seconds, mut nanoseconds) = (None, None, None, 0);
    if c.eat('T') {
        hours = c.component('H');
        minutes = c.component('M');
        if !c.0.is_empty() {
            seconds = Some(c.number()?);
            if c.eat('.') {
                nanoseconds = c.fraction()?;
            }
            c.after('S')?;
        }
        any = hours.or(minutes).or(seconds).is_some();
    }
    if !any || !c.0.is_empty() {
        return None;
    }
    let value = |n: Option<u32>| u64::from(n.unwrap_or(0));
    let months = value(months);
    let days = (value(years) + months / 12) * 365 + months % 12 * 30 + value(days);
    let seconds = days * SECONDS_PER_DAY + value(hours) * 3600 + value(minutes) * 60 + value(seconds);
    (seconds < MAX_SECONDS).then(|| Duration::new(seconds, nanoseconds))
}

/// Writes an `xs:duration`; `None` if it is too long.
pub(crate) fn format_duration(duration: Duration) -> Option<String> {
    let total = duration.as_secs();
    if total >= MAX_SECONDS {
        return None;
    }
    let (days, rest) = (total / SECONDS_PER_DAY, total % SECONDS_PER_DAY);
    let mut text = String::from("P");
    if days != 0 {
        text.push_str(&format!("{days}D"));
    }
    if rest != 0 || duration.subsec_nanos() != 0 || days == 0 {
        text.push('T');
        let (hours, minutes, seconds) = (rest / 3600, rest / 60 % 60, rest % 60);
        if hours != 0 {
            text.push_str(&format!("{hours}H"));
        }
        if minutes != 0 {
            text.push_str(&format!("{minutes}M"));
        }
        if seconds != 0 || duration.subsec_nanos() != 0 || total == 0 {
            text.push_str(&format!("{seconds}{}S", fraction(duration.subsec_nanos())));
        }
    }
    Some(text)
}

/// The decimals of a second with their point, or nothing.
fn fraction(nanoseconds: u32) -> String {
    if nanoseconds == 0 {
        String::new()
    } else {
        format!(".{nanoseconds:09}").trim_end_matches('0').to_owned()
    }
}

/// What remains to read of a text.
struct Cursor<'a>(&'a str);

impl Cursor<'_> {
    fn eat(&mut self, c: char) -> bool {
        match self.0.strip_prefix(c) {
            Some(rest) => {
                self.0 = rest;
                true
            }
            None => false,
        }
    }

    fn after(&mut self, c: char) -> Option<&mut Self> {
        self.eat(c).then_some(self)
    }

    /// A number of exactly `count` digits.
    fn digits(&mut self, count: usize) -> Option<u32> {
        let (digits, rest) = self.0.split_at_checked(count)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        self.0 = rest;
        digits.parse().ok()
    }

    fn count_digits(&self) -> usize {
        self.0.bytes().take_while(u8::is_ascii_digit).count()
    }

    /// A number of 31 bits.
    fn number(&mut self) -> Option<u32> {
        self.digits(self.count_digits()).filter(|n| i32::try_from(*n).is_ok())
    }

    /// A number in front of `designator`, or nothing if it is of another.
    fn component(&mut self, designator: char) -> Option<u32> {
        let mut ahead = Cursor(self.0);
        let number = ahead.number()?;
        ahead.after(designator)?;
        self.0 = ahead.0;
        Some(number)
    }

    /// The digits after the point, in nanoseconds. Those after the ninth are dropped.
    fn fraction(&mut self) -> Option<u32> {
        let (digits, rest) = self.0.split_at_checked(self.count_digits())?;
        if digits.is_empty() {
            return None;
        }
        self.0 = rest;
        Some(
            digits
                .bytes()
                .chain(core::iter::repeat(b'0'))
                .take(9)
                .fold(0, |n, b| n * 10 + u32::from(b - b'0')),
        )
    }
}
