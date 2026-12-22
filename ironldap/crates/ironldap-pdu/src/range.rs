//! Ranged retrieval of attribute values ([MS-ADTS] 3.1.1.3.1.3.3): Active Directory returns at most
//! `MaxValRange` values of an attribute per entry (1500 by default), as `member;range=0-1499`, and the client asks
//! for the next ones with `member;range=1500-*`.
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use core::fmt;

use crate::common::parse_decimal;
use crate::{PartialAttribute, SearchResultEntry};

/// A range of values: `low` to `high`, both included; `high` is `None` for `*`, the end of the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueRange {
    pub low: u32,
    pub high: Option<u32>,
}

impl ValueRange {
    /// From `low` to the end.
    pub const fn from(low: u32) -> Self {
        Self { low, high: None }
    }

    /// `count` values from `low` (`count` > 0).
    pub const fn sized(low: u32, count: u32) -> Self {
        Self {
            low,
            high: Some(low.saturating_add(count.saturating_sub(1))),
        }
    }

    /// `true` when the range goes to the last value.
    pub const fn is_last(self) -> bool {
        self.high.is_none()
    }

    /// The attribute description that asks for this range of `attribute`: `member;range=0-1499`.
    pub fn describe(self, attribute: &str) -> String {
        format!("{attribute};range={self}")
    }

    /// Splits an attribute description into its name (with its other options) and its range option, if it has
    /// one: `member;range=0-1499` gives `member` and `0-1499`.
    pub fn parse_description(description: &str) -> Option<(String, Self)> {
        let mut name = String::new();
        let mut range = None;
        for (i, part) in description.split(';').enumerate() {
            let value = part
                .get(..6)
                .filter(|p| p.eq_ignore_ascii_case("range="))
                .and_then(|_| part.get(6..));
            match value {
                Some(value) if i > 0 && range.is_none() => range = Some(Self::parse(value)?),
                _ => {
                    if !name.is_empty() {
                        name.push(';');
                    }
                    name.push_str(part);
                }
            }
        }
        range.map(|range| (name, range))
    }

    fn parse(value: &str) -> Option<Self> {
        let (low, high) = value.split_once('-')?;
        let low = parse_decimal(low)?;
        let high = match high {
            "*" => None,
            high => Some(parse_decimal(high)?),
        };
        Some(Self { low, high })
    }
}

impl fmt::Display for ValueRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.high {
            Some(high) => write!(f, "{}-{high}", self.low),
            None => write!(f, "{}-*", self.low),
        }
    }
}

impl SearchResultEntry {
    /// The values of `attribute` in this entry and their range: a ranged description (`member;range=0-1499`), or
    /// the plain one, which holds every value (`ValueRange::from(0)`). The ranged one wins when both are there:
    /// the plain one is then empty.
    pub fn ranged_attribute(&self, attribute: &str) -> Option<(&PartialAttribute, ValueRange)> {
        let ranged = self.attributes.iter().find_map(|a| {
            let (name, range) = ValueRange::parse_description(&a.attr_type)?;
            name.eq_ignore_ascii_case(attribute).then_some((a, range))
        });
        ranged.or_else(|| {
            let plain = self
                .attributes
                .iter()
                .find(|a| a.attr_type.eq_ignore_ascii_case(attribute))?;
            Some((plain, ValueRange::from(0)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions() {
        assert_eq!(
            ValueRange::parse_description("member;range=0-1499"),
            Some((String::from("member"), ValueRange::sized(0, 1500)))
        );
        assert_eq!(
            ValueRange::parse_description("member;Range=1500-*"),
            Some((String::from("member"), ValueRange::from(1500)))
        );
        assert_eq!(
            ValueRange::parse_description("member;binary;range=3-4"),
            Some((String::from("member;binary"), ValueRange { low: 3, high: Some(4) }))
        );
        assert_eq!(ValueRange::parse_description("member"), None);
        for bad in [
            "member;range=x-1",
            "member;range=+0-1",
            "member;range=0-+1",
            "member;range=-1",
        ] {
            assert_eq!(ValueRange::parse_description(bad), None, "{bad}");
        }
        assert_eq!(ValueRange::sized(2, 2).describe("member"), "member;range=2-3");
        assert_eq!(ValueRange::from(4).describe("member"), "member;range=4-*");
    }

    /// An empty `member` next to `member;range=0-1` is not "no members".
    #[test]
    fn ranged_wins_over_an_empty_plain_attribute() {
        let entry = SearchResultEntry {
            object_name: String::from("CN=Group"),
            attributes: vec![
                PartialAttribute::new("member", Vec::<Vec<u8>>::new()),
                PartialAttribute::new("member;range=0-1", ["CN=a", "CN=b"]),
            ],
        };
        let (attribute, range) = entry.ranged_attribute("member").unwrap();
        assert_eq!(attribute.values.len(), 2);
        assert_eq!(range, ValueRange { low: 0, high: Some(1) });
    }

    #[test]
    fn entry_lookup() {
        let entry = SearchResultEntry {
            object_name: String::from("CN=g"),
            attributes: vec![
                PartialAttribute::new("cn", ["g"]),
                PartialAttribute::new("member;range=0-1", ["a", "b"]),
            ],
        };
        let (attribute, range) = entry.ranged_attribute("Member").unwrap();
        assert_eq!(attribute.values.len(), 2);
        assert_eq!(range, ValueRange { low: 0, high: Some(1) });
        assert_eq!(entry.ranged_attribute("cn").unwrap().1, ValueRange::from(0));
        assert!(entry.ranged_attribute("mail").is_none());
    }
}
