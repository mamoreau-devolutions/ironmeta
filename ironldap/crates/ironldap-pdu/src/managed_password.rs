//! The passwords that Active Directory manages: those of local administrators (Windows LAPS, [MS-ADA2]) and of group
//! managed service accounts ([MS-ADTS] 2.2.19).
//!
//! [MS-ADA2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use core::fmt;
use core::time::Duration;
use std::time::SystemTime;

use ironldap_core::{DecodeError, DecodeResult};
use zeroize::Zeroizing;

use crate::{SearchResultEntry, ad};

const HEADER_LEN: usize = 16;

/// The password of a local administrator that Windows LAPS manages: the text of `msLAPS-Password`, and of what
/// [`LapsEncryptedPassword`] decrypts to. Its `Debug` output has no password.
#[derive(Clone, PartialEq, Eq)]
pub struct LapsPassword {
    /// The local account.
    pub account_name: String,
    pub password: String,
    /// When the password was set; `None` when the text does not say.
    pub update_time: Option<SystemTime>,
}

impl LapsPassword {
    /// The attribute that holds it in clear, for those who may read it.
    pub const ATTRIBUTE: &str = "msLAPS-Password";

    /// Reads the JSON text of the attribute ([MS-ADA2] 2.64).
    ///
    /// [MS-ADA2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/
    pub fn parse(json: &[u8]) -> DecodeResult<Self> {
        // The error does not quote the text, which has the password.
        let error = |reason: &str| DecodeError::invalid_field("LapsPassword", "json", reason);
        let members = core::str::from_utf8(json)
            .ok()
            .and_then(json::string_members)
            .ok_or_else(|| error("not the JSON expected"))?;
        let (mut account_name, mut password, mut update_time) = (None, None, None);
        for (name, value) in members {
            match name.as_str() {
                "n" => account_name = Some(value.ok_or_else(|| error("the account is no string"))?),
                "p" => password = Some(value.ok_or_else(|| error("the password is no string"))?),
                "t" => {
                    update_time = value
                        .filter(|text| text.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|text| i64::from_str_radix(&text, 16).ok())
                        .and_then(ad::file_time);
                }
                _ => {}
            }
        }
        Ok(Self {
            account_name: account_name.ok_or_else(|| error("no account"))?,
            password: password.ok_or_else(|| error("no password"))?,
            update_time,
        })
    }

    /// Reads what decrypting [`LapsEncryptedPassword::blob`] gives: the same JSON, in UTF-16 with a null behind.
    pub fn parse_decrypted(plaintext: &[u8]) -> DecodeResult<Self> {
        let text = ad::decode_utf16(plaintext)
            .ok_or_else(|| DecodeError::invalid_field("LapsPassword", "plaintext", "not UTF-16"))?;
        Self::parse(text.trim_end_matches('\0').as_bytes())
    }
}

impl fmt::Debug for LapsPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LapsPassword")
            .field("account_name", &self.account_name)
            .field("update_time", &self.update_time)
            .finish_non_exhaustive()
    }
}

/// A value of `msLAPS-EncryptedPassword`, or of its history and the attributes of the recovery mode password of
/// domain controllers ([MS-ADA2] 2.66).
///
/// [MS-ADA2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LapsEncryptedPassword {
    /// When the password was set; `None` when the value is no date.
    pub update_time: Option<SystemTime>,
    /// The encrypted password, for DPAPI-NG: [`LapsPassword::parse_decrypted`] reads the result.
    pub blob: Vec<u8>,
}

impl LapsEncryptedPassword {
    pub const ATTRIBUTE: &str = "msLAPS-EncryptedPassword";

    pub fn decode(value: &[u8]) -> DecodeResult<Self> {
        let u32_at = |at: usize| Some(u32::from_le_bytes(*value.get(at..)?.first_chunk()?));
        let decode = || {
            // The high half of the time comes first.
            let (high, low, len) = (u32_at(0)?, u32_at(4)?, u32_at(8)?);
            let blob = value.get(HEADER_LEN..)?;
            (usize::try_from(len).ok()? == blob.len()).then(|| Self {
                update_time: i64::try_from(u64::from(high) << 32 | u64::from(low))
                    .ok()
                    .and_then(ad::file_time),
                blob: blob.to_vec(),
            })
        };
        decode().ok_or_else(|| {
            DecodeError::invalid_field("LapsEncryptedPassword", "length", "not the size that the value says")
        })
    }
}

/// The passwords of a group managed service account: the value of `msDS-ManagedPassword`
/// (`MSDS-MANAGEDPASSWORD_BLOB`), which a domain controller gives to those allowed to use the account, over an
/// encrypted connection.
///
/// The passwords are 256 random bytes, seldom valid text: they are the UTF-16LE code units, for hashing or for
/// Windows functions, and must not go through a `String`. The `Debug` output has none.
#[derive(Clone, PartialEq, Eq)]
pub struct ManagedPassword {
    pub current: AccountPassword,
    /// The one before, which may still be in use; `None` when there is none.
    pub previous: Option<AccountPassword>,
    /// After how long to read the password again.
    pub query_interval: Duration,
    /// For how long the password stays the same. Longer than `query_interval` in the last minutes of a password, when
    /// `current` is already the next one.
    pub unchanged_interval: Duration,
}

impl ManagedPassword {
    pub const ATTRIBUTE: &str = "msDS-ManagedPassword";

    pub fn decode(value: &[u8]) -> DecodeResult<Self> {
        let error = |field, reason: &str| DecodeError::invalid_field("ManagedPassword", field, reason);
        let Some((header, _)) = value.split_first_chunk::<HEADER_LEN>() else {
            return Err(error("length", "too short"));
        };
        let offset = |at: usize| usize::from(u16::from_le_bytes([header[at], header[at + 1]]));
        let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if offset(0) != 1 || usize::try_from(len).ok() != Some(value.len()) {
            return Err(error("version", "not a managed password of version 1"));
        }
        let body = |offset: usize| value.get(offset..).filter(|_| offset >= HEADER_LEN);
        let password = |offset: usize| {
            let (units, _) = body(offset)?.as_chunks::<2>();
            let end = units.iter().position(|unit| *unit == [0, 0])?;
            Some(AccountPassword(Zeroizing::new(units[..end].as_flattened().to_vec())))
        };
        let interval = |offset: usize| {
            let units = u64::from_le_bytes(*body(offset)?.first_chunk()?);
            Some(Duration::from_secs(units / 10_000_000) + Duration::from_nanos(units % 10_000_000 * 100))
        };
        let no_end = || error("password", "a password without an end");
        let out_of_bounds = || error("interval", "out of bounds");
        Ok(Self {
            current: password(offset(8)).ok_or_else(no_end)?,
            previous: match offset(10) {
                0 => None,
                previous => Some(password(previous).ok_or_else(no_end)?),
            },
            query_interval: interval(offset(12)).ok_or_else(out_of_bounds)?,
            unchanged_interval: interval(offset(14)).ok_or_else(out_of_bounds)?,
        })
    }

    /// Reads the attribute of `entry`, and wipes it. `None` when the entry does not have it.
    pub fn from_entry(entry: SearchResultEntry) -> DecodeResult<Option<Self>> {
        let mut attributes = entry.attributes.into_iter();
        let Some(attribute) = attributes.find(|a| a.attr_type.eq_ignore_ascii_case(Self::ATTRIBUTE)) else {
            return Ok(None);
        };
        let values: Vec<_> = attribute.values.into_iter().map(Zeroizing::new).collect();
        values.first().map(|value| Self::decode(value)).transpose()
    }

    /// The passwords, in the order to try them: in its last minutes, the one in use is `previous`
    /// ([MS-ADTS] 3.1.1.4.5.39).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub fn in_order(&self) -> impl Iterator<Item = &AccountPassword> {
        let is_next = self.unchanged_interval > self.query_interval;
        let (before, after) = if is_next {
            (self.previous.as_ref(), None)
        } else {
            (None, self.previous.as_ref())
        };
        before.into_iter().chain([&self.current]).chain(after)
    }
}

/// A password that Active Directory made: random UTF-16 code units, which are nearly never valid text. Wiped when dropped,
/// and not in the `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountPassword(Zeroizing<Vec<u8>>);

impl AccountPassword {
    /// The password in UTF-16LE, without a null at the end: what the NT hash is made from, for NTLM.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The password as text, with U+FFFD in the place of each lone surrogate. Windows makes the AES keys of Kerberos
    /// from this, so it is a password for Kerberos, but not for NTLM.
    pub fn to_text(&self) -> Zeroizing<String> {
        let units = || self.0.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit));
        let chars = || char::decode_utf16(units()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
        // The exact capacity, so that no copy stays behind in memory.
        let mut text = Zeroizing::new(String::with_capacity(chars().map(char::len_utf8).sum()));
        text.extend(chars());
        text
    }
}

impl fmt::Debug for AccountPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountPassword")
    }
}

impl fmt::Debug for ManagedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedPassword")
            .field("query_interval", &self.query_interval)
            .field("unchanged_interval", &self.unchanged_interval)
            .finish_non_exhaustive()
    }
}

/// As much of JSON ([RFC 8259]) as a LAPS password needs: the members of an object, whose values are strings or
/// something to skip.
///
/// [RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
mod json {
    use core::iter::Peekable;
    use core::str::Chars;

    const MAX_DEPTH: usize = 16;

    /// The members of the object `text`, in order; a value that is no string is `None`.
    pub(super) fn string_members(text: &str) -> Option<Vec<(String, Option<String>)>> {
        let mut parser = Parser(text.chars().peekable());
        let mut members = Vec::new();
        parser.object(0, &mut |name, value| members.push((name, value)))?;
        parser.skip_spaces();
        parser.0.next().is_none().then_some(members)
    }

    struct Parser<'a>(Peekable<Chars<'a>>);

    impl Parser<'_> {
        fn skip_spaces(&mut self) {
            while self.0.next_if(|c| matches!(c, ' ' | '\t' | '\r' | '\n')).is_some() {}
        }

        /// The next character that is no space, when it is `expected`.
        fn token(&mut self, expected: char) -> Option<()> {
            self.skip_spaces();
            self.0.next_if_eq(&expected).map(drop)
        }

        fn object(&mut self, depth: usize, on_member: &mut dyn FnMut(String, Option<String>)) -> Option<()> {
            self.token('{')?;
            if self.token('}').is_some() {
                return Some(());
            }
            loop {
                self.skip_spaces();
                let name = self.string()?;
                self.token(':')?;
                let value = self.value(depth)?;
                on_member(name, value);
                if self.token(',').is_none() {
                    return self.token('}');
                }
            }
        }

        /// A value: the string, or `None` for one of another type, which is only checked.
        fn value(&mut self, depth: usize) -> Option<Option<String>> {
            if depth > MAX_DEPTH {
                return None;
            }
            self.skip_spaces();
            match self.0.peek()? {
                '"' => self.string().map(Some),
                '{' => self.object(depth + 1, &mut |_, _| {}).map(|()| None),
                '[' => {
                    self.token('[')?;
                    if self.token(']').is_some() {
                        return Some(None);
                    }
                    loop {
                        self.value(depth + 1)?;
                        if self.token(',').is_none() {
                            return self.token(']').map(|()| None);
                        }
                    }
                }
                _ => {
                    let mut word = String::new();
                    while let Some(c) = self
                        .0
                        .next_if(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    {
                        word.push(c);
                    }
                    let is_number =
                        word.starts_with(|c: char| c == '-' || c.is_ascii_digit()) && word.parse::<f64>().is_ok();
                    (is_number || matches!(word.as_str(), "true" | "false" | "null")).then_some(None)
                }
            }
        }

        fn string(&mut self) -> Option<String> {
            self.0.next_if_eq(&'"')?;
            let mut out = String::new();
            loop {
                match self.0.next()? {
                    '"' => return Some(out),
                    '\\' => out.push(match self.0.next()? {
                        c @ ('"' | '\\' | '/') => c,
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => self.escaped_unit()?,
                        _ => return None,
                    }),
                    c if c < ' ' => return None,
                    c => out.push(c),
                }
            }
        }

        /// The character of a `\uXXXX`, with the low surrogate that must follow a high one.
        fn escaped_unit(&mut self) -> Option<char> {
            let high = self.hex()?;
            if !(0xD800..0xDC00).contains(&high) {
                return char::from_u32(high);
            }
            self.0.next_if_eq(&'\\')?;
            self.0.next_if_eq(&'u')?;
            let low = self.hex()?.checked_sub(0xDC00).filter(|low| *low < 0x400)?;
            char::from_u32(0x1_0000 + ((high - 0xD800) << 10) + low)
        }

        fn hex(&mut self) -> Option<u32> {
            (0..4).try_fold(0, |value, _| Some(value << 4 | self.0.next()?.to_digit(16)?))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn laps() {
        // The example of [MS-ADA2] 2.64.
        let json = r#"{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!5"}"#;
        let password = LapsPassword::parse(json.as_bytes()).unwrap();
        assert_eq!(
            (password.account_name.as_str(), password.password.as_str()),
            ("Administrator", "A6a3#7%eb!5")
        );
        assert!(ad::format_generalized_time(password.update_time.unwrap()).starts_with("20220130"));
        assert!(!format!("{password:?}").contains("A6a3"));
        let utf16: Vec<u8> = json.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        assert_eq!(LapsPassword::parse_decrypted(&utf16).unwrap(), password);

        let text = r#" { "x" : [1, {"p":"no"}, -1.5e3, true] , "p":"é\"\u00e9\ud83d\ude00\/","n":"a"} "#;
        let other = LapsPassword::parse(text.as_bytes()).unwrap();
        assert_eq!(
            (other.account_name.as_str(), other.password.as_str(), other.update_time),
            ("a", "é\"é😀/", None)
        );
        for bad in [
            "",
            "[]",
            "{",
            "null",
            r#"{"n":"a"}"#,
            r#"{"n":"a","p":1}"#,
            r#"{"n":"a","p":"secret"#,
            r#"{"n":"a","p":"secret"}x"#,
            r#"{"n":"a","p":"secret",}"#,
            r#"{"n":"a","p":"secret","x":nan}"#,
            r#"{"n":"a","p":"secret\ud800"}"#,
            &format!(r#"{{"n":"a","p":"secret","x":{}}}"#, "[".repeat(100_000)),
        ] {
            let error = LapsPassword::parse(bad.as_bytes()).unwrap_err();
            assert!(!error.to_string().contains("secret"), "{error}");
        }
    }

    #[test]
    fn encrypted_laps() {
        let value = [
            0xB4, 0x61, 0xD8, 0x01, 0xDE, 0x1C, 0xC4, 0x41, 3, 0, 0, 0, 0, 0, 0, 0, 7, 8, 9,
        ];
        let decoded = LapsEncryptedPassword::decode(&value).unwrap();
        assert_eq!(decoded.blob, [7, 8, 9]);
        assert!(ad::format_generalized_time(decoded.update_time.unwrap()).starts_with("2022"));
        for len in 0..value.len() {
            assert!(LapsEncryptedPassword::decode(&value[..len]).is_err(), "{len}");
        }
    }

    #[test]
    fn managed() {
        let mut value = [0; 48];
        for (index, byte) in [(0, 1), (4, 48), (8, 16), (10, 22), (12, 32), (14, 40), (22, 0x42)] {
            value[index] = byte;
        }
        // A null byte that is half of a code unit does not end a password, and neither does half a surrogate pair.
        let current = [0x00, 0xD8, 0x41, 0x00];
        value[16..20].copy_from_slice(&current);
        value[32..40].copy_from_slice(&864_000_000_000_u64.to_le_bytes());
        value[40..48].copy_from_slice(&36_000_000_000_u64.to_le_bytes());
        let decoded = ManagedPassword::decode(&value).unwrap();
        assert_eq!(decoded.current.as_bytes(), current);
        assert_eq!(*decoded.current.to_text(), "\u{FFFD}A");
        assert_eq!(decoded.previous.as_ref().unwrap().as_bytes(), [0x42, 0]);
        let order = |password: &ManagedPassword| password.in_order().map(|p| p.as_bytes().len()).collect::<Vec<_>>();
        assert_eq!(order(&decoded), [4, 2]);
        assert_eq!(decoded.query_interval, Duration::from_secs(86_400));
        assert_eq!(decoded.unchanged_interval, Duration::from_secs(3_600));
        // The last minutes of a password: the next one is there, and not in use.
        value[40..48].copy_from_slice(&864_000_000_001_u64.to_le_bytes());
        assert_eq!(order(&ManagedPassword::decode(&value).unwrap()), [2, 4]);
        value[10] = 0;
        let decoded = ManagedPassword::decode(&value).unwrap();
        assert_eq!((decoded.previous.is_none(), order(&decoded)), (true, vec![4]));
        for (index, wrong) in [(0, 2), (4, 47), (8, 0), (8, 47), (12, 41), (14, 8)] {
            let mut bad = value;
            bad[index] = wrong;
            assert!(ManagedPassword::decode(&bad).is_err(), "{index}");
        }
    }
}
