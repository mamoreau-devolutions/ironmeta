//! [`DnsText`]: the names and strings of the protocol, byte for byte.

use core::fmt;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
use ironmsrpc_ndr::{NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType};

/// A name or another string, in UTF-8 as far as the server keeps to it.
///
/// It holds the bytes as they came: a record can only be deleted with the bytes that were read, and a DNS label may
/// have any byte. Displaying it replaces what is not UTF-8.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct DnsText(Vec<u8>);

impl DnsText {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The text, or `None` when the bytes are not UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }

    /// Whether the names are the same, as DNS compares them: without the case of ASCII letters.
    pub fn is_same_name(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }

    /// Whether it is the root of a zone in the calls for records: empty, or `@`.
    pub fn is_zone_root(&self) -> bool {
        self.0.is_empty() || self.0 == b"@"
    }

    /// Whether it ends with the dot that makes a name absolute, and not with an escaped one.
    pub fn is_absolute(&self) -> bool {
        self.0.split_last().is_some_and(|(last, rest)| {
            *last == b'.' && rest.iter().rev().take_while(|b| **b == b'\\').count() % 2 == 0
        })
    }

    /// This name below `parent`, or alone when the parent is the root of the zone.
    #[must_use]
    pub fn below(&self, parent: &Self) -> Self {
        if parent.is_zone_root() {
            return self.clone();
        }
        Self([self.as_bytes(), b".", parent.as_bytes()].concat())
    }

    /// The absolute name of this node of `zone`: an absolute name stays as it is.
    #[must_use]
    pub fn absolute(&self, zone: &Self) -> Self {
        if self.is_absolute() {
            return self.clone();
        }
        let mut name = if self.is_zone_root() {
            zone.clone()
        } else {
            self.below(zone)
        };
        if !name.is_absolute() {
            name.0.push(b'.');
        }
        name
    }
}

impl fmt::Display for DnsText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&String::from_utf8_lossy(&self.0))
    }
}

impl fmt::Debug for DnsText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{}\"", self.0.escape_ascii())
    }
}

impl From<&str> for DnsText {
    fn from(text: &str) -> Self {
        Self(text.as_bytes().to_vec())
    }
}

impl From<String> for DnsText {
    fn from(text: String) -> Self {
        Self(text.into_bytes())
    }
}

impl From<&String> for DnsText {
    fn from(text: &String) -> Self {
        Self::from(text.as_str())
    }
}

impl From<&Self> for DnsText {
    fn from(text: &Self) -> Self {
        text.clone()
    }
}

/// `[string] char*`: the terminator is added when encoding and removed when decoding.
impl NdrType for DnsText {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for DnsText {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.0.len() + 1)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if self.0.contains(&0) {
            return Err(EncodeError::invalid_field(
                "DnsText",
                "string",
                "a zero byte in a terminated string",
            ));
        }
        e.write_count(0)?;
        e.write_count(self.0.len() + 1)?;
        e.write_bytes(&self.0);
        e.write_u8(0);
        Ok(())
    }
}

impl NdrDecode for DnsText {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let max_count = d.read_count()?;
        d.push_conformance(max_count);
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let max_count = d.pop_conformance()?;
        let offset = d.read_count()?;
        let count = d.read_count()?;
        if offset.checked_add(count).is_none_or(|end| end > max_count) {
            return Err(DecodeError::invalid_field(
                "DnsText",
                "actual count",
                format!("offset {offset} + {count} characters exceed the maximum count {max_count}"),
            ));
        }
        d.check_count(count)?;
        let bytes = d.read_bytes(count)?;
        Ok(Self(bytes.iter().copied().take_while(|b| *b != 0).collect()))
    }
}
