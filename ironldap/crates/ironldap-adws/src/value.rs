//! The strings and the typed values of a document.

use core::fmt::{self, Write as _};
use core::ops::Deref;
use std::borrow::Cow;
use std::sync::Arc;

/// A string that copies cheaply, because names and namespaces repeat in every element.
#[derive(Clone)]
pub struct XmlStr(Repr);

#[derive(Clone)]
enum Repr {
    Static(&'static str),
    Shared(Arc<str>),
}

impl XmlStr {
    pub const fn from_static(value: &'static str) -> Self {
        Self(Repr::Static(value))
    }

    pub fn as_str(&self) -> &str {
        match &self.0 {
            Repr::Static(value) => value,
            Repr::Shared(value) => value,
        }
    }
}

impl Default for XmlStr {
    fn default() -> Self {
        Self::from_static("")
    }
}

impl Deref for XmlStr {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for XmlStr {
    fn from(value: &str) -> Self {
        Self(Repr::Shared(value.into()))
    }
}

impl From<String> for XmlStr {
    fn from(value: String) -> Self {
        Self(Repr::Shared(value.into()))
    }
}

impl PartialEq for XmlStr {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for XmlStr {}

impl PartialEq<str> for XmlStr {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for XmlStr {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl fmt::Debug for XmlStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Display for XmlStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

/// The content of an element or an attribute. The binary format keeps the type of a value; its text is what an XML
/// document would hold.
///
/// `Debug` shows no content, because it may be a password.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Text {
    String(XmlStr),
    Bool(bool),
    Int(i64),
    UInt64(u64),
    Float(f32),
    Double(f64),
    Decimal(Decimal),
    DateTime(DateTime),
    /// A duration in units of 100 nanoseconds.
    TimeSpan(i64),
    /// Its text is base64.
    Bytes(Vec<u8>),
    /// A UUID, whose text starts with `urn:uuid:`. The bytes are those of the wire, where the first three fields are
    /// little-endian.
    UniqueId([u8; 16]),
    /// A UUID, with its bytes as in [`Text::UniqueId`].
    Uuid([u8; 16]),
    /// A name with a prefix, which the namespaces in scope explain.
    QName {
        prefix: char,
        name: XmlStr,
    },
    /// Values with a space between them; none is itself a list.
    List(Vec<Self>),
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(value) => write!(f, "String({} bytes)", value.len()),
            Self::Bytes(value) => write!(f, "Bytes({} bytes)", value.len()),
            Self::List(values) => write!(f, "List({} values)", values.len()),
            _ => f.write_str("Value"),
        }
    }
}

impl From<&str> for Text {
    fn from(value: &str) -> Self {
        Self::String(value.into())
    }
}

impl From<String> for Text {
    fn from(value: String) -> Self {
        Self::String(value.into())
    }
}

impl From<XmlStr> for Text {
    fn from(value: XmlStr) -> Self {
        Self::String(value)
    }
}

impl From<bool> for Text {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for Text {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<Vec<u8>> for Text {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

impl Text {
    /// The characters of the value, without escapes.
    pub fn to_text(&self) -> Cow<'_, str> {
        use base64::Engine as _;

        Cow::Owned(match self {
            Self::String(value) => return Cow::Borrowed(value),
            Self::Bool(value) => return Cow::Borrowed(if *value { "true" } else { "false" }),
            Self::Int(value) => value.to_string(),
            Self::UInt64(value) => value.to_string(),
            Self::Float(value) if value.is_infinite() => return Cow::Borrowed(infinity(value.is_sign_negative())),
            Self::Float(value) => value.to_string(),
            Self::Double(value) if value.is_infinite() => return Cow::Borrowed(infinity(value.is_sign_negative())),
            Self::Double(value) => value.to_string(),
            Self::Decimal(value) => value.to_string(),
            Self::DateTime(value) => value.to_string(),
            Self::TimeSpan(ticks) => duration(*ticks),
            Self::Bytes(value) => base64::engine::general_purpose::STANDARD.encode(value),
            Self::UniqueId(value) => format!("urn:uuid:{}", uuid(value)),
            Self::Uuid(value) => uuid(value),
            Self::QName { prefix, name } => format!("{prefix}:{name}"),
            Self::List(values) => {
                let mut text = String::new();
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        text.push(' ');
                    }
                    text.push_str(&value.to_text());
                }
                text
            }
        })
    }
}

const fn infinity(negative: bool) -> &'static str {
    if negative { "-INF" } else { "INF" }
}

fn uuid(bytes: &[u8; 16]) -> String {
    let [a, b, c, d, e, f, g, h, rest @ ..] = *bytes;
    let mut text = format!(
        "{:08x}-{:04x}-{:04x}-",
        u32::from_le_bytes([a, b, c, d]),
        u16::from_le_bytes([e, f]),
        u16::from_le_bytes([g, h])
    );
    for (index, byte) in rest.iter().enumerate() {
        if index == 2 {
            text.push('-');
        }
        let _ = write!(text, "{byte:02x}");
    }
    text
}

const TICKS_PER_SECOND: u64 = 10_000_000;

/// The fraction of a second, with its point and without zeros at the end.
fn write_fraction(f: &mut impl fmt::Write, ticks: u64) -> fmt::Result {
    let fraction = ticks % TICKS_PER_SECOND;
    if fraction == 0 {
        return Ok(());
    }
    f.write_str(format!(".{fraction:07}").trim_end_matches('0'))
}

/// A duration as `xs:duration` writes it, such as `-PT5M44S`: the examples of the specification and .NET do so, although
/// \[MC-NBFX\] 2.2.3.23 describes another form.
fn duration(ticks: i64) -> String {
    let sign = if ticks < 0 { "-" } else { "" };
    let ticks = ticks.unsigned_abs();
    if ticks == 0 {
        return "PT0S".to_owned();
    }
    let seconds = ticks / TICKS_PER_SECOND;
    let mut text = format!("{sign}P");
    let mut part = |value: u64, unit: char| {
        if value != 0 {
            let _ = write!(text, "{value}{unit}");
        }
    };
    part(seconds / 86400, 'D');
    if ticks.is_multiple_of(86400 * TICKS_PER_SECOND) {
        return text;
    }
    text.push('T');
    let mut part = |value: u64, unit: char| {
        if value != 0 {
            let _ = write!(text, "{value}{unit}");
        }
    };
    part(seconds / 3600 % 24, 'H');
    part(seconds / 60 % 60, 'M');
    if !ticks.is_multiple_of(60 * TICKS_PER_SECOND) {
        let _ = write!(text, "{}", seconds % 60);
        let _ = write_fraction(&mut text, ticks);
        text.push('S');
    }
    text
}

/// A decimal number: a coefficient of 96 bits, divided by a power of ten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decimal {
    negative: bool,
    scale: u8,
    coefficient: u128,
}

impl Decimal {
    /// `coefficient / 10^scale`; `None` for more than 96 bits or 28 decimals.
    pub fn new(negative: bool, coefficient: u128, scale: u8) -> Option<Self> {
        (coefficient >> 96 == 0 && scale <= 28).then_some(Self {
            negative,
            scale,
            coefficient,
        })
    }

    /// From the DECIMAL structure of \[MS-OAUT\] 2.2.26.
    pub(crate) fn from_wire(bytes: [u8; 16]) -> Option<Self> {
        let [_, _, scale, sign, h0, h1, h2, h3, low @ ..] = bytes;
        let coefficient =
            (u128::from(u32::from_le_bytes([h0, h1, h2, h3])) << 64) | u128::from(u64::from_le_bytes(low));
        Self::new(
            match sign {
                0 => false,
                0x80 => true,
                _ => return None,
            },
            coefficient,
            scale,
        )
    }

    pub(crate) fn to_wire(self) -> [u8; 16] {
        let mut wire = [0; 16];
        let [l0, l1, l2, l3, l4, l5, l6, l7, h0, h1, h2, h3, ..] = self.coefficient.to_le_bytes();
        wire[2] = self.scale;
        wire[3] = if self.negative { 0x80 } else { 0 };
        wire[4..].copy_from_slice(&[h0, h1, h2, h3, l0, l1, l2, l3, l4, l5, l6, l7]);
        wire
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("-")?;
        }
        let unit = 10u128.pow(u32::from(self.scale));
        write!(f, "{}", self.coefficient / unit)?;
        let fraction = self.coefficient % unit;
        if fraction != 0 {
            let digits = format!("{fraction:0width$}", width = usize::from(self.scale));
            write!(f, ".{}", digits.trim_end_matches('0'))?;
        }
        Ok(())
    }
}

/// What the time of a [`DateTime`] is relative to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateTimeKind {
    Unspecified,
    Utc,
    /// The local time of the sender, whose offset is not in the document: the text has none either.
    Local,
}

/// A date and time, in units of 100 nanoseconds since the start of the year 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    ticks: u64,
    kind: DateTimeKind,
}

impl DateTime {
    /// The start of the year 10000.
    const END: u64 = 3_155_378_976_000_000_000;

    /// `None` after the year 9999.
    pub fn from_ticks(ticks: u64, kind: DateTimeKind) -> Option<Self> {
        (ticks < Self::END).then_some(Self { ticks, kind })
    }

    pub const fn ticks(self) -> u64 {
        self.ticks
    }

    pub const fn kind(self) -> DateTimeKind {
        self.kind
    }

    pub(crate) fn from_wire(value: u64) -> Option<Self> {
        let kind = match value >> 62 {
            0 => DateTimeKind::Unspecified,
            1 => DateTimeKind::Utc,
            2 => DateTimeKind::Local,
            _ => return None,
        };
        Self::from_ticks(value & (u64::MAX >> 2), kind)
    }

    pub(crate) const fn to_wire(self) -> u64 {
        let kind = match self.kind {
            DateTimeKind::Unspecified => 0,
            DateTimeKind::Utc => 1,
            DateTimeKind::Local => 2,
        };
        self.ticks | (kind << 62)
    }
}

/// As `xs:dateTime`, always with the time: the examples of the specification have it at midnight too, although
/// \[MC-NBFX\] 2.2.3.12 leaves it out.
impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.ticks / TICKS_PER_SECOND;
        // Years that start in March put the leap day last: 306 days separate March of the year 0 from the year 1.
        let days = seconds / 86400 + 306;
        let (era, day_of_era) = (days / 146_097, days % 146_097);
        let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let from_march = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * from_march + 2) / 5 + 1;
        let month = if from_march < 10 {
            from_march + 3
        } else {
            from_march - 9
        };
        let year = era * 400 + year_of_era + u64::from(month <= 2);
        write!(f, "{year:04}-{month:02}-{day:02}")?;
        write!(
            f,
            "T{:02}:{:02}:{:02}",
            seconds / 3600 % 24,
            seconds / 60 % 60,
            seconds % 60
        )?;
        write_fraction(f, self.ticks)?;
        f.write_str(if self.kind == DateTimeKind::Utc { "Z" } else { "" })
    }
}
