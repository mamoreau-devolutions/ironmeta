use std::fmt;
use std::str::FromStr;

use crate::{Error, Result};

/// A GUID, in the order of its text. So they sort as their texts do.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Guid([u8; 16]);

impl Guid {
    /// `0x31B2F340_016D_11D2_945F_00C04FB984F9` is `{31B2F340-016D-11D2-945F-00C04FB984F9}`.
    pub const fn new(digits: u128) -> Self {
        Self(digits.to_be_bytes())
    }

    pub(crate) const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    /// From the bytes that a security descriptor has.
    pub const fn from_le_bytes(bytes: [u8; 16]) -> Self {
        let [a, b, c, d, e, f, g, h, rest @ ..] = bytes;
        let [i, j, k, l, m, n, o, p] = rest;
        Self([d, c, b, a, f, e, h, g, i, j, k, l, m, n, o, p])
    }
}

impl fmt::Display for Guid {
    /// In braces and capitals, as group policies have them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("{")?;
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02X}")?;
        }
        f.write_str("}")
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Guid {
    type Err = Error;

    /// Takes only the form with braces.
    fn from_str(text: &str) -> Result<Self> {
        let error = || Error::malformed("GUID", format!("{text:?}"));
        let digits = text
            .strip_prefix('{')
            .and_then(|text| text.strip_suffix('}'))
            .ok_or_else(error)?;
        let groups: Vec<&str> = digits.split('-').collect();
        if groups.iter().map(|group| group.len()).ne([8, 4, 4, 4, 12])
            || !groups.iter().all(|group| group.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(error());
        }
        u128::from_str_radix(&groups.concat(), 16)
            .map(Self::new)
            .map_err(|_| error())
    }
}
