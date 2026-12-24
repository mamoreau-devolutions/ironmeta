//! The arrays of the protocol: a number of elements and a pointer to them.

use ironmsrpc_ndr::{
    DecodeError, DecodeResult, EncodeError, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax,
    NdrType,
};

/// A 32-bit count, then a pointer to that many elements. A count that is not the number of the elements does not
/// decode.
///
/// `MEMBER` says how it stands in a structure: see [`SizedArray`] and [`MemberArray`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CountedArray<T, const MEMBER: bool> {
    count: u32,
    /// `None` without elements.
    elements: Option<Vec<T>>,
}

/// A structure of its own, such as `DHCP_BINARY_DATA` or `DHCP_IP_ARRAY`.
pub type SizedArray<T> = CountedArray<T, false>;
/// Two members of a larger structure, which NDR64 does not align as one.
pub type MemberArray<T> = CountedArray<T, true>;

impl<T, const MEMBER: bool> CountedArray<T, MEMBER> {
    pub fn as_slice(&self) -> &[T] {
        self.elements.as_deref().unwrap_or_default()
    }

    pub fn into_vec(self) -> Vec<T> {
        self.elements.unwrap_or_default()
    }
}

impl<T, const MEMBER: bool> Default for CountedArray<T, MEMBER> {
    fn default() -> Self {
        Self {
            count: 0,
            elements: None,
        }
    }
}

impl<T, const MEMBER: bool> From<Vec<T>> for CountedArray<T, MEMBER> {
    fn from(elements: Vec<T>) -> Self {
        Self {
            // More elements do not encode.
            count: u32::try_from(elements.len()).unwrap_or(u32::MAX),
            elements: (!elements.is_empty()).then_some(elements),
        }
    }
}

impl<T, const MEMBER: bool> NdrType for CountedArray<T, MEMBER> {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl<T: NdrEncode, const MEMBER: bool> NdrEncode for CountedArray<T, MEMBER> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if u32::try_from(self.as_slice().len()) != Ok(self.count) {
            return Err(EncodeError::invalid_field("CountedArray", "count", "too many elements"));
        }
        if !MEMBER {
            e.align(Self::alignment(e.syntax()));
        }
        self.count.encode_inline(e)?;
        self.elements.encode_inline(e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.elements.encode_deferred(e)
    }
}

impl<T: NdrDecode, const MEMBER: bool> NdrDecode for CountedArray<T, MEMBER> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        if !MEMBER {
            d.align(Self::alignment(d.syntax()))?;
        }
        Ok(Self {
            count: u32::decode_inline(d)?,
            elements: Option::decode_inline(d)?,
        })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.elements.decode_deferred(d)?;
        let found = self.as_slice().len();
        if u32::try_from(found) != Ok(self.count) {
            return Err(DecodeError::invalid_field(
                "CountedArray",
                "count",
                format!("{} for {found} elements", self.count),
            ));
        }
        if found == 0 {
            self.elements = None;
        }
        Ok(())
    }
}
