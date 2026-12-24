//! The lists in a rule: a number of elements and a pointer to them.

use ironmsrpc_ndr::{
    DecodeError, DecodeResult, EncodeError, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax,
    NdrType,
};

/// The most elements in a list of a rule, by the ranges of the interface definition.
pub const MAX_ELEMENTS: usize = 10_000;

/// A 32-bit count, then a pointer to that many elements, as a structure of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct List<T> {
    count: u32,
    /// `None` without elements.
    elements: Option<Vec<T>>,
}

impl<T> List<T> {
    pub(crate) fn into_vec(self) -> Vec<T> {
        self.elements.unwrap_or_default()
    }
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self {
            count: 0,
            elements: None,
        }
    }
}

impl<T> From<Vec<T>> for List<T> {
    fn from(elements: Vec<T>) -> Self {
        Self {
            // Too many do not encode.
            count: u32::try_from(elements.len()).unwrap_or(u32::MAX),
            elements: (!elements.is_empty()).then_some(elements),
        }
    }
}

fn is_too_long(count: u32) -> bool {
    usize::try_from(count).map_or(true, |count| count > MAX_ELEMENTS)
}

impl<T> NdrType for List<T> {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl<T: NdrEncode> NdrEncode for List<T> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if is_too_long(self.count) {
            return Err(EncodeError::invalid_field("List", "count", "too many elements"));
        }
        e.align(Self::alignment(e.syntax()));
        self.count.encode_inline(e)?;
        self.elements.encode_inline(e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.elements.encode_deferred(e)
    }
}

impl<T: NdrDecode> NdrDecode for List<T> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        d.align(Self::alignment(d.syntax()))?;
        let count = u32::decode_inline(d)?;
        if is_too_long(count) {
            return Err(DecodeError::invalid_field(
                "List",
                "count",
                format!("{count} is above {MAX_ELEMENTS}"),
            ));
        }
        Ok(Self {
            count,
            elements: Option::decode_inline(d)?,
        })
    }

    /// A count that is not the number of the elements does not decode: a condition would be lost.
    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.elements.decode_deferred(d)?;
        let found = self.elements.as_ref().map_or(0, Vec::len);
        if u32::try_from(found) != Ok(self.count) {
            return Err(DecodeError::invalid_field(
                "List",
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
