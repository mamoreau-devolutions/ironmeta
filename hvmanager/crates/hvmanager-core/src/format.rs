//! Human-readable formatting utilities for Hyper-V metrics and properties.

use std::time::Duration;

use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// Format a VM uptime duration as `d.hh:mm:ss` or `hh:mm:ss` (empty when zero).
pub fn format_uptime(uptime: Duration) -> String {
    let total_secs = uptime.as_secs();
    if total_secs == 0 {
        return String::new();
    }
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    let seconds = total_secs % 60;
    if days > 0 {
        format!("{days}.{hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    }
}

/// Format megabytes cleanly (`4096 MB` or `0 MB`).
pub fn format_memory_mb(mb: u64) -> String {
    if mb == 0 {
        return String::new();
    }
    format!("{mb} MB")
}

/// Format bytes into GiB / MiB / KiB / B for virtual disk inspection and sizing.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GB", value / GIB)
    } else if value >= MIB {
        format!("{:.2} MB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a MAC address string (`00155D02DC01`) into colon- or hyphen-delimited form (`00-15-5D-02-DC-01`).
pub fn format_mac_address(raw: &str) -> String {
    let hex: String = raw.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return raw.to_owned();
    }
    let bytes = hex.as_bytes();
    let mut out = String::with_capacity(17);
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        if idx > 0 {
            out.push('-');
        }
        out.push(char::from(chunk[0]).to_ascii_uppercase());
        out.push(char::from(chunk[1]).to_ascii_uppercase());
    }
    out
}

/// Show a time of WMI, in the DMTF form (`20261230143025.000000-300`) or that of WinRM (`2026-12-30T19:30:25.123456Z`),
/// on the clock of this computer.
pub fn format_dmtf_datetime(raw: &str) -> String {
    let Some(time) = parse_datetime(raw) else {
        return raw.trim().to_owned();
    };
    // Not every system tells its offset: keep that of the time then.
    show_datetime(time, UtcOffset::local_offset_at(time).unwrap_or(time.offset()))
}

fn show_datetime(time: OffsetDateTime, offset: UtcOffset) -> String {
    let time = time.to_offset(offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

fn parse_datetime(raw: &str) -> Option<OffsetDateTime> {
    let raw = raw.trim();
    // The date and the time, then the rest from the fraction of the second on.
    let is_iso = raw.contains('T');
    let digits: String = raw.chars().filter(char::is_ascii_digit).take(14).collect();
    let number = |range: std::ops::Range<usize>| digits.get(range)?.parse::<u8>().ok();
    let date = Date::from_calendar_date(
        digits.get(..4)?.parse().ok()?,
        Month::try_from(number(4..6)?).ok()?,
        number(6..8)?,
    );
    let time = Time::from_hms(number(8..10)?, number(10..12)?, number(12..14)?);
    let rest = raw.get(if is_iso { 19 } else { 14 }..)?;
    let offset = match rest.rfind(['+', '-']) {
        Some(sign) => {
            let minutes: i32 = match rest[sign + 1..].split_once(':') {
                Some((hours, minutes)) => hours.parse::<i32>().ok()? * 60 + minutes.parse::<i32>().ok()?,
                None => rest[sign + 1..].parse().ok()?,
            };
            let seconds = minutes * 60;
            UtcOffset::from_whole_seconds(if rest[sign..].starts_with('-') {
                -seconds
            } else {
                seconds
            })
            .ok()?
        }
        None => UtcOffset::UTC,
    };
    Some(PrimitiveDateTime::new(date.ok()?, time.ok()?).assume_offset(offset))
}

/// As [`format_dmtf_datetime`], but empty for the zero of Windows file times: Hyper-V gives it for "never".
pub fn format_optional_datetime(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("1601") || trimmed.starts_with("1600-12-31") || trimmed.starts_with("16001231") {
        return String::new();
    }
    format_dmtf_datetime(trimmed)
}

/// Parse an ISO-8601 duration (`P0DT0H0M30S`) or DMTF interval (`00000000000030.000000:000`) into seconds.
pub fn parse_wmi_interval_seconds(raw: &str) -> u32 {
    let trimmed = raw.trim();
    if trimmed.len() >= 14 && trimmed.as_bytes()[..14].iter().all(u8::is_ascii_digit) {
        let days: u32 = trimmed[0..8].parse().unwrap_or(0);
        let hours: u32 = trimmed[8..10].parse().unwrap_or(0);
        let mins: u32 = trimmed[10..12].parse().unwrap_or(0);
        let secs: u32 = trimmed[12..14].parse().unwrap_or(0);
        return days
            .saturating_mul(86_400)
            .saturating_add(hours.saturating_mul(3_600))
            .saturating_add(mins.saturating_mul(60))
            .saturating_add(secs);
    }
    // Parse ISO-8601 subset `P<d>DT<h>H<m>M<s>S`
    if let Some(rest) = trimmed.strip_prefix('P') {
        let mut total = 0u32;
        let mut num = 0u32;
        let mut in_time = false;
        for ch in rest.chars() {
            match ch {
                'T' => in_time = true,
                '0'..='9' => {
                    num = num.saturating_mul(10).saturating_add(u32::from(ch as u8 - b'0'));
                }
                'D' => {
                    total = total.saturating_add(num.saturating_mul(86_400));
                    num = 0;
                }
                'H' if in_time => {
                    total = total.saturating_add(num.saturating_mul(3_600));
                    num = 0;
                }
                'M' if in_time => {
                    total = total.saturating_add(num.saturating_mul(60));
                    num = 0;
                }
                'S' if in_time => {
                    total = total.saturating_add(num);
                    num = 0;
                }
                _ => {
                    num = 0;
                }
            }
        }
        return total;
    }
    trimmed.parse().unwrap_or(0)
}

/// Format seconds as a DMTF WMI interval (`ddddddddhhmmss.000000:000`).
pub fn format_dmtf_interval_seconds(seconds: u32) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let mins = (seconds % 3_600) / 60;
    let secs = seconds % 60;
    format!("{days:08}{hours:02}{mins:02}{secs:02}.000000:000")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_formats_days_and_hours() {
        assert_eq!(format_uptime(Duration::ZERO), "");
        assert_eq!(format_uptime(Duration::from_secs(3661)), "01:01:01");
        assert_eq!(format_uptime(Duration::from_secs(90_061)), "1.01:01:01");
    }

    #[test]
    fn mac_address_formats_hex_pairs() {
        assert_eq!(format_mac_address("00155d02dc01"), "00-15-5D-02-DC-01");
        assert_eq!(format_mac_address("00:15:5D:02:DC:01"), "00-15-5D-02-DC-01");
        assert_eq!(format_mac_address("invalid"), "invalid");
    }

    #[test]
    fn intervals_round_trip() {
        assert_eq!(parse_wmi_interval_seconds("P0DT0H30M0S"), 1800);
        assert_eq!(parse_wmi_interval_seconds("00000000000045.000000:000"), 45);
        assert_eq!(format_dmtf_interval_seconds(95), "00000000000135.000000:000");
        assert_eq!(parse_wmi_interval_seconds(&format_dmtf_interval_seconds(3725)), 3725);
    }

    #[test]
    fn the_zero_of_file_times_is_never() {
        assert_eq!(format_optional_datetime("16010101000000.000000-000"), "");
        assert_eq!(format_optional_datetime("16001231190000.000000-300"), "");
        assert_ne!(format_optional_datetime("20261230143025.000000-300"), "");
    }

    #[test]
    fn datetimes_parse_both_dmtf_and_iso() {
        let show = |raw, minutes: i32| {
            let time = parse_datetime(raw).expect("a time");
            show_datetime(time, UtcOffset::from_whole_seconds(minutes * 60).expect("an offset"))
        };
        assert_eq!(show("20261230143025.000000-300", 0), "2026-12-30 19:30:25");
        assert_eq!(show("20261230143025.000000-300", -300), "2026-12-30 14:30:25");
        assert_eq!(show("2026-12-30T19:30:25.123456Z", 60), "2026-12-30 20:30:25");
        assert_eq!(show("2026-12-30T19:30:25-05:00", 0), "2026-12-31 00:30:25");
        assert_eq!(format_dmtf_datetime("soon"), "soon");
        assert_eq!(format_dmtf_datetime(""), "");
    }
}
