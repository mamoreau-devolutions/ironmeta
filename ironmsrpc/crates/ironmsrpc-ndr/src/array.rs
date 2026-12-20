//! Arrays (\[C706\] 14.3.3, [MS-RPCE] 2.2.5.3.2).
//!
//! - A fixed array `T a[N]` is a `[T; N]`: its elements.
//! - A conformant array `[size_is(n)] T a[]` is a `Vec<T>`: its maximum count (hoisted to the front of the
//!   enclosing structure), then its elements.
//! - A conformant varying array `[size_is(m), length_is(n)] T a[]` is a [`ConformantVaryingArray<T>`]: its
//!   maximum count (hoisted), then in place its offset, actual count and elements.
//! - A varying array `[length_is(n)] T a[N]` is a [`VaryingArray<T, N>`]: offset, actual count, elements.
//!
//! Elements are marshaled inline one after the other; the referents of their embedded pointers follow the last
//! element. Multidimensional conformant arrays are not supported.

use crate::{
    DecodeError, DecodeResult, EncodeError, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax,
    NdrType,
};

fn encode_elements<T: NdrEncode>(items: &[T], e: &mut NdrEncoder) -> EncodeResult<()> {
    items.iter().try_for_each(|item| item.encode_inline(e))
}

fn encode_elements_deferred<T: NdrEncode>(items: &[T], e: &mut NdrEncoder) -> EncodeResult<()> {
    items.iter().try_for_each(|item| item.encode_deferred(e))
}

fn decode_elements<T: NdrDecode>(count: usize, d: &mut NdrDecoder<'_>) -> DecodeResult<Vec<T>> {
    d.check_count(count)?;
    (0..count).map(|_| T::decode_inline(d)).collect()
}

fn decode_elements_deferred<T: NdrDecode>(items: &mut [T], d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
    items.iter_mut().try_for_each(|item| item.decode_deferred(d))
}

impl<T: NdrType, const N: usize> NdrType for [T; N] {
    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax)
    }
}

impl<T: NdrEncode, const N: usize> NdrEncode for [T; N] {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_elements(self, e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_elements_deferred(self, e)
    }
}

impl<T: NdrDecode, const N: usize> NdrDecode for [T; N] {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let items = decode_elements::<T>(N, d)?;
        items
            .try_into()
            .map_err(|_| DecodeError::invalid_field("FixedArray", "elements", "wrong element count"))
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        decode_elements_deferred(self, d)
    }
}

/// A conformant array: its maximum count is the number of elements.
impl<T: NdrType> NdrType for Vec<T> {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax)
    }
}

impl<T: NdrEncode> NdrEncode for Vec<T> {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.len())
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_elements(self, e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_elements_deferred(self, e)
    }
}

impl<T: NdrDecode> NdrDecode for Vec<T> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let count = d.read_count()?;
        d.push_conformance(count);
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let count = d.pop_conformance()?;
        decode_elements(count, d)
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        decode_elements_deferred(self, d)
    }
}

/// Writes the offset and actual count of a varying array, and checks them against its maximum count.
fn encode_variance(
    context: &'static str,
    max_count: usize,
    offset: usize,
    len: usize,
    e: &mut NdrEncoder,
) -> EncodeResult<()> {
    if offset.checked_add(len).is_none_or(|end| end > max_count) {
        return Err(EncodeError::invalid_field(
            context,
            "actual count",
            format!("offset {offset} + {len} elements exceed the maximum count {max_count}"),
        ));
    }
    e.write_count(offset)?;
    e.write_count(len)
}

/// Reads the offset and actual count of a varying array, and checks them against its maximum count.
fn decode_variance(context: &'static str, max_count: usize, d: &mut NdrDecoder<'_>) -> DecodeResult<(usize, usize)> {
    let offset = d.read_count()?;
    let len = d.read_count()?;
    if offset.checked_add(len).is_none_or(|end| end > max_count) {
        return Err(DecodeError::invalid_field(
            context,
            "actual count",
            format!("offset {offset} + {len} elements exceed the maximum count {max_count}"),
        ));
    }
    Ok((offset, len))
}

/// A conformant varying array: room for `max_count` elements, of which `items` (starting at `offset`) are
/// transmitted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ConformantVaryingArray<T> {
    pub max_count: usize,
    pub offset: usize,
    pub items: Vec<T>,
}

impl<T> ConformantVaryingArray<T> {
    /// An array whose elements are all transmitted.
    pub fn new(items: Vec<T>) -> Self {
        Self {
            max_count: items.len(),
            offset: 0,
            items,
        }
    }
}

impl<T> From<Vec<T>> for ConformantVaryingArray<T> {
    fn from(items: Vec<T>) -> Self {
        Self::new(items)
    }
}

impl<T: NdrType> NdrType for ConformantVaryingArray<T> {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax).max(syntax.pointer_size())
    }
}

impl<T: NdrEncode> NdrEncode for ConformantVaryingArray<T> {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.max_count)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_variance(
            "ConformantVaryingArray",
            self.max_count,
            self.offset,
            self.items.len(),
            e,
        )?;
        encode_elements(&self.items, e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_elements_deferred(&self.items, e)
    }
}

impl<T: NdrDecode> NdrDecode for ConformantVaryingArray<T> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let count = d.read_count()?;
        d.push_conformance(count);
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let max_count = d.pop_conformance()?;
        let (offset, len) = decode_variance("ConformantVaryingArray", max_count, d)?;
        Ok(Self {
            max_count,
            offset,
            items: decode_elements(len, d)?,
        })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        decode_elements_deferred(&mut self.items, d)
    }
}

/// A varying array of at most `N` elements, of which `items` (starting at `offset`) are transmitted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct VaryingArray<T, const N: usize> {
    pub offset: usize,
    pub items: Vec<T>,
}

impl<T, const N: usize> VaryingArray<T, N> {
    pub fn new(items: Vec<T>) -> Self {
        Self { offset: 0, items }
    }
}

impl<T: NdrType, const N: usize> NdrType for VaryingArray<T, N> {
    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax).max(syntax.pointer_size())
    }
}

impl<T: NdrEncode, const N: usize> NdrEncode for VaryingArray<T, N> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_variance("VaryingArray", N, self.offset, self.items.len(), e)?;
        encode_elements(&self.items, e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_elements_deferred(&self.items, e)
    }
}

impl<T: NdrDecode, const N: usize> NdrDecode for VaryingArray<T, N> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let (offset, len) = decode_variance("VaryingArray", N, d)?;
        Ok(Self {
            offset,
            items: decode_elements(len, d)?,
        })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        decode_elements_deferred(&mut self.items, d)
    }
}
