//! Date and time on a host's clock, to schedule operations there.

use std::fmt;

/// A minute on the clock of a host, with that host's offset from UTC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub utc_offset_mins: i16,
}

impl HostTime {
    /// The DMTF form that WMI methods take.
    pub fn to_dmtf(self) -> String {
        let sign = if self.utc_offset_mins < 0 { '-' } else { '+' };
        format!(
            "{:04}{:02}{:02}{:02}{:02}00.000000{sign}{:03}",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.utc_offset_mins.unsigned_abs()
        )
    }

    /// Whether this comes after `other`, both being on the same clock.
    pub fn is_after(self, other: Self) -> bool {
        let key = |time: Self| (time.year, time.month, time.day, time.hour, time.minute);
        key(self) > key(other)
    }
}

impl fmt::Display for HostTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmtf_has_the_offset_in_minutes() {
        let mut time = HostTime {
            year: 2027,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            utc_offset_mins: -300,
        };
        assert_eq!(time.to_dmtf(), "20270102030400.000000-300");
        time.utc_offset_mins = 60;
        assert_eq!(time.to_dmtf(), "20270102030400.000000+060");
    }

    #[test]
    fn times_compare_from_the_year_down() {
        let time = |day, hour| HostTime {
            year: 2027,
            month: 1,
            day,
            hour,
            ..Default::default()
        };
        assert!(time(2, 0).is_after(time(1, 23)));
        assert!(!time(1, 5).is_after(time(1, 5)));
    }
}
