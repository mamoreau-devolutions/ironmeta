//! The texts and times of the messages, which the protocol writes in several ways: arrays of a fixed size, arrays
//! with a count, in characters or in bytes, and strings with room for more.

use core::fmt;
use core::ops::Deref;
use std::time::{Duration, SystemTime};

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use ironmsrpc_ndr::{NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType, WideString};

use crate::message::Counted;

/// Cuts a text at its NUL.
pub(crate) fn utf16z(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(units.get(..end).unwrap_or_default())
}

fn read_units(d: &mut NdrDecoder<'_>, count: usize) -> DecodeResult<Vec<u16>> {
    d.align(2)?;
    let length = count
        .checked_mul(2)
        .ok_or_else(|| DecodeError::invalid_field("text", "count", "too large"))?;
    let (units, _) = d.read_bytes(length)?.as_chunks::<2>();
    Ok(units.iter().map(|&unit| u16::from_le_bytes(unit)).collect())
}

/// Writes a text and NULs up to `count` characters. The text is not in the error: it may be a password.
fn padded_units(text: &str, count: usize) -> EncodeResult<Vec<u16>> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    if units.len() > count {
        return Err(EncodeError::invalid_field(
            "text",
            "length",
            format!("{} characters in a field of {count}", units.len()),
        ));
    }
    units.resize(count, 0);
    Ok(units)
}

/// A text in an array of `N` characters (`WCHAR name[N]`), without its NULs. One that fills the array has none.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct FixedText<const N: usize>(pub String);

impl<const N: usize> FixedText<N> {
    pub(crate) fn from_units(units: &[u16]) -> Self {
        Self(utf16z(units))
    }

    pub(crate) fn to_units(&self) -> EncodeResult<Vec<u16>> {
        padded_units(&self.0, N)
    }
}

impl<const N: usize> From<&str> for FixedText<N> {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl<const N: usize> Deref for FixedText<N> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<const N: usize> fmt::Display for FixedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const N: usize> NdrType for FixedText<N> {
    fn alignment(_: NdrSyntax) -> usize {
        2
    }
}

impl<const N: usize> NdrEncode for FixedText<N> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.to_units()?.into_iter().for_each(|unit| e.write_u16(unit));
        Ok(())
    }
}

impl<const N: usize> NdrDecode for FixedText<N> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        read_units(d, N).map(|units| Self::from_units(&units))
    }
}

/// A password in an array of `N` characters. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct FixedPassword<const N: usize>(pub String);

impl<const N: usize> fmt::Debug for FixedPassword<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixedPassword(..)")
    }
}

/// The characters of a text of which the count is another parameter (`[size_is(Count)] PWCHAR`), NULs included.
/// The methods disagree on what they count, so each one has its constructor. `Debug` shows the length only, for some
/// are passwords or messages to a user.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Characters(pub Vec<u16>);

impl Characters {
    /// A text and its NUL, counted in characters.
    pub fn terminated(text: &str) -> Self {
        Self(text.encode_utf16().chain([0]).collect())
    }

    /// A text without a NUL, for a method whose text says that the count is in bytes, while its IDL takes it as a
    /// number of characters. Both are met: the count is the length in bytes, and the array has that many
    /// characters, of which the second half are NULs.
    pub fn in_bytes(text: &str) -> Self {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.resize(units.len() * 2, 0);
        Self(units)
    }

    /// As [`in_bytes`](Self::in_bytes), with a NUL that is counted.
    pub fn terminated_in_bytes(text: &str) -> Self {
        let mut units = Self::terminated(text).0;
        units.resize(units.len() * 2, 0);
        Self(units)
    }

    /// An empty buffer of `count` characters, for a server to fill.
    pub fn room(count: usize) -> Self {
        Self(vec![0; count])
    }

    /// The text up to the first NUL, whichever way it was counted.
    pub fn text(&self) -> String {
        utf16z(&self.0)
    }
}

impl fmt::Debug for Characters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Characters({})", self.0.len())
    }
}

impl Counted for Characters {
    fn count(&self) -> Option<usize> {
        Some(self.0.len())
    }
}

impl NdrType for Characters {
    const CONFORMANT: bool = true;

    fn alignment(_: NdrSyntax) -> usize {
        2
    }
}

impl NdrEncode for Characters {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.0.encode_conformance(e)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.0.encode_inline(e)
    }
}

impl NdrDecode for Characters {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        Vec::<u16>::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let count = d.pop_conformance()?;
        read_units(d, count).map(Self)
    }
}

/// A `[string]` with a password. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretText(pub String);

impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(..)")
    }
}

impl NdrType for SecretText {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        WideString::alignment(syntax)
    }
}

impl NdrEncode for SecretText {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        WideString::from(self.0.as_str()).encode_conformance(e)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        WideString::from(self.0.as_str()).encode_inline(e)
    }
}

impl NdrDecode for SecretText {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        WideString::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        WideString::decode_inline(d).map(|text| Self(text.0))
    }
}

/// A `[string]` in a buffer of a size of its own (`size_is` or `max_is`), which is its maximum count on the wire.
/// `Debug` shows the lengths only, for one of them is an invitation into a session.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomyText {
    /// The characters the buffer has room for, the NUL included.
    pub room: usize,
    pub text: String,
}

impl RoomyText {
    pub fn new(room: usize, text: &str) -> Self {
        Self {
            room,
            text: text.to_owned(),
        }
    }
}

/// An empty text, which still has its NUL.
impl Default for RoomyText {
    fn default() -> Self {
        Self::new(1, "")
    }
}

impl fmt::Debug for RoomyText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let length = self.text.encode_utf16().count();
        write!(f, "RoomyText({length} characters in {})", self.room)
    }
}

impl NdrType for RoomyText {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for RoomyText {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.room)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let count = self.text.encode_utf16().count() + 1;
        if count > self.room {
            return Err(EncodeError::invalid_field(
                "RoomyText",
                "length",
                format!("{count} characters in a buffer of {}", self.room),
            ));
        }
        e.write_count(0)?;
        e.write_count(count)?;
        padded_units(&self.text, count)?
            .into_iter()
            .for_each(|unit| e.write_u16(unit));
        Ok(())
    }
}

impl NdrDecode for RoomyText {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        WideString::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let room = d.pop_conformance()?;
        d.push_conformance(room);
        let text = WideString::decode_inline(d)?.0;
        Ok(Self { room, text })
    }
}

/// A `FILETIME`: units of 100 ns since 1601-01-01 UTC. 0 when there is no such time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FileTime(pub i64);

impl FileTime {
    /// 1970-01-01 as a `FILETIME`.
    const UNIX_EPOCH: i64 = 116_444_736_000_000_000;

    /// The time; `None` when it is not set, or not one that this system can hold.
    pub fn to_system_time(self) -> Option<SystemTime> {
        if self.0 <= 0 {
            return None;
        }
        let since_unix = self.0 - Self::UNIX_EPOCH;
        let magnitude = since_unix.unsigned_abs();
        let distance = Duration::new(
            magnitude / 10_000_000,
            u32::try_from(magnitude % 10_000_000).ok()? * 100,
        );
        if since_unix < 0 {
            SystemTime::UNIX_EPOCH.checked_sub(distance)
        } else {
            SystemTime::UNIX_EPOCH.checked_add(distance)
        }
    }
}

impl NdrType for FileTime {
    fn alignment(syntax: NdrSyntax) -> usize {
        i64::alignment(syntax)
    }
}

impl NdrEncode for FileTime {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.0.encode_inline(e)
    }
}

impl NdrDecode for FileTime {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        i64::decode_inline(d).map(Self)
    }
}
