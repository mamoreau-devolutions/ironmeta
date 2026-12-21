//! `[range]` checks, pipes and multidimensional arrays.
//!
//! - `[range(min, max)] T` (\[MS-RPCE\] 2.2.4.14.1, 3.1.1.5.3.2.2.4) is a [`Ranged<T, MIN, MAX>`]: the value of
//!   an integer, or the maximum count of an array or string, checked on both ends.
//! - `pipe T` (\[C706\] 14.3.11, \[MS-RPCE\] 2.2.5.3.4.5) is a [`Pipe<T>`]: chunks, each a count then its
//!   elements (and, in NDR64, the negated count), ended by an empty chunk. [`NdrEncoder::write_pipe_chunk`] and
//!   [`NdrDecoder::read_pipe_chunk`] write and read a pipe chunk by chunk.
//! - `[size_is(a, b)] T x[][]` is a [`MultiConformantArray<T, D>`] and `[size_is(a, b), length_is(c, d)] T
//!   x[][]` a [`MultiConformantVaryingArray<T, D>`]: the maximum counts of the `D` dimensions (hoisted), then,
//!   for a varying array, the offset and actual count of each dimension, then the elements in row-major order.

use core::ops::Deref;

use crate::{
    DecodeError, DecodeResult, EncodeError, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax,
    NdrType,
};

/// What a `[range]` attribute bounds: the value of an integer, the maximum count of an array or string.
pub trait RangeValue {
    /// A pointer: its referent comes after the inline part, so the range is checked only then.
    const POINTER: bool = false;

    fn range_value(&self) -> i128;

    /// Whether the value is in `[min, max]`.
    fn in_range(&self, min: i128, max: i128) -> bool {
        (min..=max).contains(&self.range_value())
    }
}

macro_rules! range_integer {
    ($($ty:ty),*) => {$(
        impl RangeValue for $ty {
            fn range_value(&self) -> i128 {
                i128::from(*self)
            }
        }
    )*};
}

range_integer!(u8, i8, u16, i16, u32, i32, u64, i64);

fn count_value(count: usize) -> i128 {
    i128::try_from(count).unwrap_or(i128::MAX)
}

impl<T> RangeValue for Vec<T> {
    fn range_value(&self) -> i128 {
        count_value(self.len())
    }
}

impl<T> RangeValue for crate::ConformantVaryingArray<T> {
    fn range_value(&self) -> i128 {
        count_value(self.max_count)
    }
}

impl<T: RangeValue> RangeValue for Option<T> {
    const POINTER: bool = true;

    /// The range value of the referent; 0 for a null pointer, which is not checked.
    fn range_value(&self) -> i128 {
        self.as_ref().map_or(0, RangeValue::range_value)
    }

    /// A null pointer is in any range: the attribute bounds its referent.
    fn in_range(&self, min: i128, max: i128) -> bool {
        self.as_ref().is_none_or(|value| value.in_range(min, max))
    }
}

/// A value constrained by `[range(MIN, MAX)]`: encoding and decoding fail when it is outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Ranged<T, const MIN: i128, const MAX: i128>(pub(crate) T);

impl<T: RangeValue, const MIN: i128, const MAX: i128> Ranged<T, MIN, MAX> {
    /// `value`, if it is in the range.
    pub fn new(value: T) -> Result<Self, T> {
        if Self::contains(&value) {
            Ok(Self(value))
        } else {
            Err(value)
        }
    }

    pub fn into_inner(self) -> T {
        self.0
    }

    fn contains(value: &T) -> bool {
        value.in_range(MIN, MAX)
    }

    fn reason(value: &T) -> String {
        format!("{} is outside the range [{MIN}, {MAX}]", value.range_value())
    }
}

impl<T, const MIN: i128, const MAX: i128> Deref for Ranged<T, MIN, MAX> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: NdrType, const MIN: i128, const MAX: i128> NdrType for Ranged<T, MIN, MAX> {
    const CONFORMANT: bool = T::CONFORMANT;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax)
    }
}

impl<T: NdrEncode + RangeValue, const MIN: i128, const MAX: i128> NdrEncode for Ranged<T, MIN, MAX> {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if !Self::contains(&self.0) {
            return Err(EncodeError::invalid_field("Ranged", "value", Self::reason(&self.0)));
        }
        self.0.encode_conformance(e)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if !Self::contains(&self.0) {
            return Err(EncodeError::invalid_field("Ranged", "value", Self::reason(&self.0)));
        }
        self.0.encode_inline(e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.0.encode_deferred(e)
    }
}

impl<T: NdrDecode + RangeValue, const MIN: i128, const MAX: i128> NdrDecode for Ranged<T, MIN, MAX> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        T::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let value = T::decode_inline(d)?;
        // A pointer's referent, which the range bounds, is not read yet (`decode_deferred` checks it).
        if T::POINTER || Self::contains(&value) {
            Ok(Self(value))
        } else {
            Err(DecodeError::invalid_field("Ranged", "value", Self::reason(&value)))
        }
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.0.decode_deferred(d)?;
        // The referent of a pointer is only known now.
        if Self::contains(&self.0) {
            Ok(())
        } else {
            Err(DecodeError::invalid_field("Ranged", "value", Self::reason(&self.0)))
        }
    }
}

/// The largest chunk of a pipe in NDR64 (\[MS-RPCE\] 2.2.5.3.4.5).
const MAX_NDR64_CHUNK: usize = (1 << 31) - 1;

fn chunk_alignment<T: NdrType>(syntax: NdrSyntax) -> usize {
    T::alignment(syntax).max(syntax.pointer_size())
}

impl NdrEncoder {
    /// Writes a chunk of a pipe of `T`. An empty chunk ends the pipe: write it last, with
    /// [`write_pipe_end`](Self::write_pipe_end).
    pub fn write_pipe_chunk<T: NdrEncode>(&mut self, items: &[T]) -> EncodeResult<()> {
        if self.is_ndr64() && items.len() > MAX_NDR64_CHUNK {
            return Err(EncodeError::invalid_field(
                "Pipe",
                "chunk",
                "more than 2^31 - 1 elements",
            ));
        }
        self.align(chunk_alignment::<T>(self.syntax()));
        self.write_count(items.len())?;
        for item in items {
            item.encode_inline(self)?;
            item.encode_deferred(self)?;
        }
        if self.is_ndr64() {
            let count = i64::try_from(items.len()).unwrap_or(i64::MAX);
            self.write_i64(-count);
        }
        Ok(())
    }

    /// Writes the empty chunk that ends a pipe of `T`.
    pub fn write_pipe_end<T: NdrEncode>(&mut self) -> EncodeResult<()> {
        self.write_pipe_chunk::<T>(&[])
    }
}

impl NdrDecoder<'_> {
    /// Reads a chunk of a pipe of `T`: `None` for the empty chunk that ends it.
    pub fn read_pipe_chunk<T: NdrDecode>(&mut self) -> DecodeResult<Option<Vec<T>>> {
        let count = self.read_chunk_count::<T>()?;
        self.check_count(count)?;
        // `count` is the sender's: `check_count` bounds it by the bytes left, not by the size of a `T`.
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(self.read_chunk_item()?);
        }
        self.read_chunk_end(count)?;
        Ok((count > 0).then_some(items))
    }

    /// The element count that starts a chunk.
    pub(crate) fn read_chunk_count<T: NdrDecode>(&mut self) -> DecodeResult<usize> {
        self.align(chunk_alignment::<T>(self.syntax()))?;
        let count = self.read_count()?;
        if self.is_ndr64() && count > MAX_NDR64_CHUNK {
            return Err(DecodeError::invalid_field(
                "Pipe",
                "chunk",
                "more than 2^31 - 1 elements",
            ));
        }
        Ok(count)
    }

    pub(crate) fn read_chunk_item<T: NdrDecode>(&mut self) -> DecodeResult<T> {
        let mut item = T::decode_inline(self)?;
        item.decode_deferred(self)?;
        Ok(item)
    }

    /// What follows the elements of a chunk: in NDR64, their negated count.
    pub(crate) fn read_chunk_end(&mut self, count: usize) -> DecodeResult<()> {
        if self.is_ndr64() {
            let negated = self.read_i64()?;
            if negated.checked_neg().and_then(|n| usize::try_from(n).ok()) != Some(count) {
                return Err(DecodeError::invalid_field(
                    "Pipe",
                    "chunk",
                    "the trailing count is not the negated element count",
                ));
            }
        }
        Ok(())
    }
}

/// A pipe, whole: its non-empty chunks. Pipe parameters follow all the other parameters of their direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Pipe<T> {
    pub chunks: Vec<Vec<T>>,
}

impl<T> Pipe<T> {
    pub fn new(chunks: Vec<Vec<T>>) -> Self {
        Self { chunks }
    }

    /// All the elements, in order.
    pub fn into_items(self) -> Vec<T> {
        self.chunks.into_iter().flatten().collect()
    }
}

impl<T: NdrType> NdrType for Pipe<T> {
    fn alignment(syntax: NdrSyntax) -> usize {
        chunk_alignment::<T>(syntax)
    }
}

impl<T: NdrEncode> NdrEncode for Pipe<T> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        // Empty chunks would end the pipe early.
        for chunk in self.chunks.iter().filter(|c| !c.is_empty()) {
            e.write_pipe_chunk(chunk)?;
        }
        e.write_pipe_end::<T>()
    }
}

impl<T: NdrDecode> NdrDecode for Pipe<T> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let mut chunks = Vec::new();
        while let Some(chunk) = d.read_pipe_chunk()? {
            chunks.push(chunk);
        }
        Ok(Self { chunks })
    }
}

/// The number of elements of an array of dimensions `dims`.
fn element_count(dims: &[usize]) -> Option<usize> {
    dims.iter().try_fold(1_usize, |n, &d| n.checked_mul(d))
}

/// A conformant array of `D` dimensions, `[size_is(a, b, ...)] T x[][]...`: `items` holds the product of `dims`
/// elements, the last dimension varying fastest.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MultiConformantArray<T, const D: usize> {
    pub dims: [usize; D],
    pub items: Vec<T>,
}

impl<T, const D: usize> Default for MultiConformantArray<T, D> {
    fn default() -> Self {
        Self {
            dims: [0; D],
            items: Vec::new(),
        }
    }
}

impl<T, const D: usize> MultiConformantArray<T, D> {
    /// An array of dimensions `dims`, or `None` when `items` does not hold their product.
    pub fn new(dims: [usize; D], items: Vec<T>) -> Option<Self> {
        (element_count(&dims) == Some(items.len())).then_some(Self { dims, items })
    }

    /// The element at `index` (one index per dimension).
    pub fn get(&self, index: [usize; D]) -> Option<&T> {
        let mut flat = 0_usize;
        for (&at, &dim) in index.iter().zip(&self.dims) {
            if at >= dim {
                return None;
            }
            flat = flat.checked_mul(dim)?.checked_add(at)?;
        }
        self.items.get(flat)
    }
}

impl<T: NdrType, const D: usize> NdrType for MultiConformantArray<T, D> {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax)
    }
}

fn check_items<const D: usize>(context: &'static str, dims: &[usize; D], len: usize) -> EncodeResult<()> {
    if element_count(dims) == Some(len) {
        Ok(())
    } else {
        Err(EncodeError::invalid_field(
            context,
            "items",
            format!("{len} elements for the dimensions {dims:?}"),
        ))
    }
}

/// Reads `D` hoisted maximum counts (pushed in order, so popped last first).
fn decode_dims<const D: usize>(d: &mut NdrDecoder<'_>) -> DecodeResult<[usize; D]> {
    let mut dims = [0; D];
    for dim in dims.iter_mut().rev() {
        *dim = d.pop_conformance()?;
    }
    Ok(dims)
}

fn decode_items<T: NdrDecode>(context: &'static str, dims: &[usize], d: &mut NdrDecoder<'_>) -> DecodeResult<Vec<T>> {
    let count =
        element_count(dims).ok_or_else(|| DecodeError::invalid_field(context, "dimensions", "too many elements"))?;
    d.check_count(count)?;
    (0..count).map(|_| T::decode_inline(d)).collect()
}

impl<T: NdrEncode, const D: usize> NdrEncode for MultiConformantArray<T, D> {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        check_items("MultiConformantArray", &self.dims, self.items.len())?;
        self.dims.iter().try_for_each(|&dim| e.write_count(dim))
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.items.iter().try_for_each(|item| item.encode_inline(e))
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.items.iter().try_for_each(|item| item.encode_deferred(e))
    }
}

impl<T: NdrDecode, const D: usize> NdrDecode for MultiConformantArray<T, D> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        for _ in 0..D {
            let count = d.read_count()?;
            d.push_conformance(count);
        }
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let dims = decode_dims::<D>(d)?;
        let items = decode_items("MultiConformantArray", &dims, d)?;
        Ok(Self { dims, items })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.items.iter_mut().try_for_each(|item| item.decode_deferred(d))
    }
}

/// A conformant varying array of `D` dimensions: room for `max_counts`, of which, in each dimension, `lengths`
/// elements from `offsets` are transmitted (`items` holds their product, the last dimension varying fastest).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MultiConformantVaryingArray<T, const D: usize> {
    pub max_counts: [usize; D],
    pub offsets: [usize; D],
    pub lengths: [usize; D],
    pub items: Vec<T>,
}

impl<T, const D: usize> Default for MultiConformantVaryingArray<T, D> {
    fn default() -> Self {
        Self {
            max_counts: [0; D],
            offsets: [0; D],
            lengths: [0; D],
            items: Vec::new(),
        }
    }
}

impl<T, const D: usize> From<MultiConformantArray<T, D>> for MultiConformantVaryingArray<T, D> {
    /// All the elements transmitted.
    fn from(array: MultiConformantArray<T, D>) -> Self {
        Self {
            max_counts: array.dims,
            offsets: [0; D],
            lengths: array.dims,
            items: array.items,
        }
    }
}

impl<T: NdrType, const D: usize> NdrType for MultiConformantVaryingArray<T, D> {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax).max(syntax.pointer_size())
    }
}

impl<T: NdrEncode, const D: usize> NdrEncode for MultiConformantVaryingArray<T, D> {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.max_counts.iter().try_for_each(|&dim| e.write_count(dim))
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        const CTX: &str = "MultiConformantVaryingArray";
        check_items(CTX, &self.lengths, self.items.len())?;
        for ((&offset, &len), &max) in self.offsets.iter().zip(&self.lengths).zip(&self.max_counts) {
            if offset.checked_add(len).is_none_or(|end| end > max) {
                return Err(EncodeError::invalid_field(
                    CTX,
                    "actual count",
                    format!("offset {offset} + {len} elements exceed the maximum count {max}"),
                ));
            }
            e.write_count(offset)?;
            e.write_count(len)?;
        }
        self.items.iter().try_for_each(|item| item.encode_inline(e))
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.items.iter().try_for_each(|item| item.encode_deferred(e))
    }
}

impl<T: NdrDecode, const D: usize> NdrDecode for MultiConformantVaryingArray<T, D> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        MultiConformantArray::<T, D>::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        const CTX: &str = "MultiConformantVaryingArray";
        let max_counts = decode_dims::<D>(d)?;
        let mut offsets = [0; D];
        let mut lengths = [0; D];
        for i in 0..D {
            offsets[i] = d.read_count()?;
            lengths[i] = d.read_count()?;
            if offsets[i].checked_add(lengths[i]).is_none_or(|end| end > max_counts[i]) {
                return Err(DecodeError::invalid_field(
                    CTX,
                    "actual count",
                    format!(
                        "offset {} + {} elements exceed the maximum count {}",
                        offsets[i], lengths[i], max_counts[i]
                    ),
                ));
            }
        }
        let items = decode_items(CTX, &lengths, d)?;
        Ok(Self {
            max_counts,
            offsets,
            lengths,
            items,
        })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.items.iter_mut().try_for_each(|item| item.decode_deferred(d))
    }
}
