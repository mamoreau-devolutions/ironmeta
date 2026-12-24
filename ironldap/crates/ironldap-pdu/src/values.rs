//! The values of attributes of Active Directory: dates, `userAccountControl`, and the errors in its messages.

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::common::parse_decimal;

bitflags::bitflags! {
    /// The bits of `userAccountControl` ([MS-ADTS] 2.2.16) and of its computed companion.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct UserAccountControl: u32 {
        const ACCOUNT_DISABLED = 0x2;
        const HOME_DIRECTORY_REQUIRED = 0x8;
        /// In `msDS-User-Account-Control-Computed` only: read `lockoutTime` elsewhere.
        const LOCKOUT = 0x10;
        const PASSWORD_NOT_REQUIRED = 0x20;
        /// Reads as clear: a permission of the entry decides.
        const PASSWORD_CANT_CHANGE = 0x40;
        const ENCRYPTED_TEXT_PASSWORD_ALLOWED = 0x80;
        const NORMAL_ACCOUNT = 0x200;
        const INTERDOMAIN_TRUST_ACCOUNT = 0x800;
        const WORKSTATION_TRUST_ACCOUNT = 0x1000;
        const SERVER_TRUST_ACCOUNT = 0x2000;
        const DONT_EXPIRE_PASSWORD = 0x1_0000;
        const SMARTCARD_REQUIRED = 0x4_0000;
        const TRUSTED_FOR_DELEGATION = 0x8_0000;
        const NOT_DELEGATED = 0x10_0000;
        const USE_DES_KEY_ONLY = 0x20_0000;
        const DONT_REQUIRE_PREAUTHENTICATION = 0x40_0000;
        /// In `msDS-User-Account-Control-Computed` only.
        const PASSWORD_EXPIRED = 0x80_0000;
        const TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION = 0x100_0000;
        const PARTIAL_SECRETS_ACCOUNT = 0x400_0000;
        const _ = !0;
    }
}

/// 1970 in a FILETIME, which counts tenths of microseconds since 1601.
const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i64 = 10_000_000;
/// The end of the year 9999, the last that a generalized time can have.
const MAX_FILE_TIME: i64 = 2_650_467_743_999_999_999;

/// The date of a large integer attribute, such as `pwdLastSet`, `accountExpires` or
/// `msLAPS-PasswordExpirationTime`. `None` for the values that stand for no date, 0 and the largest, and for text
/// that is no such integer.
pub fn parse_file_time(value: &str) -> Option<SystemTime> {
    file_time(parse_decimal(value)?)
}

/// The value of a large integer attribute for a date; "0" for one before 1601, which it cannot hold.
pub fn format_file_time(time: SystemTime) -> String {
    ticks_since_1601(time).max(0).to_string()
}

pub(crate) fn file_time(ticks: i64) -> Option<SystemTime> {
    if !(1..=MAX_FILE_TIME).contains(&ticks) {
        return None;
    }
    let since = (ticks - UNIX_EPOCH_TICKS).unsigned_abs();
    let since = Duration::new(since / 10_000_000, u32::try_from(since % 10_000_000).ok()? * 100);
    if ticks >= UNIX_EPOCH_TICKS {
        UNIX_EPOCH.checked_add(since)
    } else {
        UNIX_EPOCH.checked_sub(since)
    }
}

fn ticks_since_1601(time: SystemTime) -> i64 {
    let ticks = |d: Duration| i64::try_from(d.as_nanos() / 100).unwrap_or(i64::MAX);
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => ticks(after).saturating_add(UNIX_EPOCH_TICKS),
        Err(before) => UNIX_EPOCH_TICKS.saturating_sub(ticks(before.duration())),
    }
}

/// The date of an attribute such as `whenChanged`, a generalized time ([RFC 4517] 3.3.13): with a fraction or not,
/// in UTC or with an offset. `None` when the text is no such date, or one before 1601.
///
/// [RFC 4517]: https://www.rfc-editor.org/rfc/rfc4517
pub fn parse_generalized_time(value: &str) -> Option<SystemTime> {
    let mut rest = value.as_bytes();
    let year = digits(&mut rest, 4)?;
    let month = digits(&mut rest, 2).filter(|month| (1..=12).contains(month))?;
    let day = digits(&mut rest, 2).filter(|day| (1..=days_in_month(year, month)).contains(day))?;
    let hour = digits(&mut rest, 2).filter(|hour| *hour < 24)?;
    // The fraction is one of the smallest unit written.
    let (mut seconds, mut unit) = (hour * 3600, 3600);
    if rest.first().is_some_and(u8::is_ascii_digit) {
        seconds += digits(&mut rest, 2).filter(|minute| *minute < 60)? * 60;
        unit = 60;
        if rest.first().is_some_and(u8::is_ascii_digit) {
            // 60 is a leap second.
            seconds += digits(&mut rest, 2).filter(|second| *second <= 60)?;
            unit = 1;
        }
    }
    let mut fraction = 0;
    if let Some((b'.' | b',', after)) = rest.split_first() {
        let len = after.iter().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 {
            return None;
        }
        // Further digits change nothing.
        let used = &after[..len.min(12)];
        let numerator = used.iter().fold(0, |value, b| value * 10 + i128::from(b - b'0'));
        let denominator = used.iter().fold(1, |value, _| value * 10);
        fraction = i64::try_from(numerator * i128::from(unit * TICKS_PER_SECOND) / denominator).ok()?;
        rest = &after[len..];
    }
    let offset = match rest.split_first()? {
        (b'Z', []) => 0,
        (sign @ (b'+' | b'-'), mut zone) => {
            let hours = digits(&mut zone, 2).filter(|hours| *hours < 24)?;
            let minutes = if zone.is_empty() {
                0
            } else {
                digits(&mut zone, 2).filter(|minutes| *minutes < 60 && zone.is_empty())?
            };
            let offset = hours * 3600 + minutes * 60;
            if *sign == b'-' { -offset } else { offset }
        }
        _ => return None,
    };
    let seconds = days_since_1970(year, month, day) * 86_400 + seconds - offset;
    file_time(seconds * TICKS_PER_SECOND + UNIX_EPOCH_TICKS + fraction)
}

/// A date as Active Directory writes it, `20261222174500.0Z`, for filters on `whenChanged`: whole seconds, in the
/// years 1601 to 9999.
pub fn format_generalized_time(time: SystemTime) -> String {
    let seconds = (ticks_since_1601(time).clamp(0, MAX_FILE_TIME) - UNIX_EPOCH_TICKS).div_euclid(TICKS_PER_SECOND);
    let (days, seconds) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let (year, month, day) = date_of(days);
    let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}.0Z")
}

/// Takes `count` digits off `rest`.
fn digits(rest: &mut &[u8], count: usize) -> Option<i64> {
    let (digits, after) = rest.split_at_checked(count)?;
    *rest = after;
    digits.iter().try_fold(0, |value, b| {
        b.is_ascii_digit().then(|| value * 10 + i64::from(b - b'0'))
    })
}

const fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The days from 1970-01-01 to a date of the Gregorian calendar.
fn days_since_1970(year: i64, month: i64, day: i64) -> i64 {
    // Years that start in March put the leap day last.
    let year = if month <= 2 { year - 1 } else { year };
    let (era, year_of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year - 719_468
}

/// The inverse of [`days_since_1970`].
fn date_of(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let (era, day_of_era) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (era * 400 + year_of_era + i64::from(month <= 2), month, day)
}

/// The Win32 error at the start of a diagnostic message of Active Directory: 0x52d (a password against the policy)
/// in `0000052D: Constraint violation - check_password_restrictions…`. `None` when there is none.
pub fn win32_error(diagnostic_message: &str) -> Option<u32> {
    let (code, _) = diagnostic_message.split_once(':')?;
    let is_code = code.len() == 8 && code.bytes().all(|b| b.is_ascii_hexdigit());
    u32::from_str_radix(code, 16).ok().filter(|_| is_code)
}

/// Why Active Directory refused a bind, from its diagnostic message, `80090308: LdapErr: …, data 52e, …`: a Win32
/// error. `None` when it does not say.
///
/// - 0x525: no such account, and 0x52e: a wrong password, or an unknown name too, as the server does not tell them apart
///   for every bind. Show the user the same text for both.
/// - 0x530 and 0x531: not at this hour, or not from this computer; 0x569: this kind of logon is not granted.
/// - 0x532 and 0x773: the password is right and has expired, or must be changed before the first logon.
/// - 0x533: the account is disabled; 0x701: it has expired; 0x775: it is locked, for some time or by too many attempts.
pub fn logon_error(diagnostic_message: &str) -> Option<u32> {
    let (_, data) = diagnostic_message.split_once(", data ")?;
    let (code, _) = data.split_once(',')?;
    let is_code = (1..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_hexdigit());
    u32::from_str_radix(code, 16).ok().filter(|code| is_code && *code != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        let time = UNIX_EPOCH + Duration::from_secs(1_797_961_501);
        assert_eq!(format_file_time(time), "134424351010000000");
        assert_eq!(parse_file_time("134424351010000000"), Some(time));
        for none in ["0", "9223372036854775807", "-1", "+1", "", "x", "2650467744000000000"] {
            assert_eq!(parse_file_time(none), None, "{none}");
        }
        assert_eq!(format_generalized_time(time), "20261222174501.0Z");
        for text in [
            "20261222174501.0Z",
            "20261222174501Z",
            "20261222124501-0500",
            "20261222174501.000Z",
            "20261222124501.0-0500",
            "20261222184501,0+01",
            "20261222174500.99999999999999999999Z",
        ] {
            let parsed = parse_generalized_time(text).unwrap();
            let gap = time.duration_since(parsed).unwrap();
            assert!(gap <= Duration::from_nanos(100), "{text}: {gap:?}");
        }
        let minute = time - Duration::from_secs(1);
        for text in [
            "202612221745Z",
            "2026122217.75Z",
            "202612221744.99999999999Z",
            "20261222174460Z",
        ] {
            let gap = minute.duration_since(parse_generalized_time(text).unwrap()).unwrap();
            assert!(gap <= Duration::from_micros(1), "{text}: {gap:?}");
        }
        for bad in [
            "",
            "2026-12-22",
            "20261222174501",
            "20261222174501.Z",
            "20261222174501.0",
            "20261322174501Z",
            "20260229000000Z",
            "20260230000000Z",
            "20261222244501Z",
            "20261222176001Z",
            "20261222174501Zx",
            "20261222174501+1",
            "20261222174501+01000",
            "2026122217450Z",
            "16001231235959Z",
        ] {
            assert_eq!(parse_generalized_time(bad), None, "{bad}");
        }
    }

    /// Every day from 1601 to 9999, in order.
    #[test]
    fn calendar() {
        let (mut year, mut month, mut day) = (1601, 1, 1);
        for days in days_since_1970(1601, 1, 1)..=days_since_1970(9999, 12, 31) {
            assert_eq!(date_of(days), (year, month, day));
            assert_eq!(days_since_1970(year, month, day), days);
            day += 1;
            if day > days_in_month(year, month) {
                (month, day) = (month + 1, 1);
            }
            if month > 12 {
                (year, month) = (year + 1, 1);
            }
        }
        assert_eq!(year, 10_000);
        assert_eq!(format_generalized_time(file_time(1).unwrap()), "16010101000000.0Z");
        assert_eq!(
            format_generalized_time(file_time(MAX_FILE_TIME).unwrap()),
            "99991231235959.0Z"
        );
    }

    #[test]
    fn logon_errors() {
        let message = |code: &str| format!("80090308: LdapErr: DSID-0C09058A, comment: error, data {code}, v4f7c");
        assert_eq!(logon_error(&message("52e")), Some(0x52E));
        assert_eq!(logon_error(&message("773")), Some(0x773));
        for none in ["0", "", "+52e", "x", "123456789"] {
            assert_eq!(logon_error(&message(none)), None, "{none}");
        }
        assert_eq!(logon_error("invalid credentials"), None);
    }

    #[test]
    fn win32_errors() {
        assert_eq!(
            win32_error("0000052D: Constraint violation - check_password_restrictions"),
            Some(0x52D)
        );
        assert_eq!(
            win32_error("80090308: LdapErr: DSID-0C09058A, data 52e, v4f7c"),
            Some(0x8009_0308)
        );
        for none in ["", "no error: here", "+000052D: x", "0000052D"] {
            assert_eq!(win32_error(none), None, "{none}");
        }
    }
}
