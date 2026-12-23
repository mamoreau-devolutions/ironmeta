//! Heaps and heap references ([MS-WMIO] 2.2.66 Heap, 2.2.69 HeapRef, 2.3.4 Heap Encoding).

use ironwmi_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{DICTIONARY, dictionary_index, read_encoded_string, write_encoded_string};

/// A NULL `HeapRef`: the item is absent.
pub const NULL_REF: u32 = 0xFFFF_FFFF;
/// The bit of a `HeapStringRef` that marks a `DictionaryReference`, and of a `HeapLength` that is always set.
pub const HIGH_BIT: u32 = 0x8000_0000;

/// Reads a `HeapLength` and the heap that follows it.
pub(crate) fn read_heap<'a>(context: &'static str, src: &mut ReadCursor<'a>) -> DecodeResult<&'a [u8]> {
    let length = src.read_u32()?;
    if length & HIGH_BIT == 0 {
        return Err(DecodeError::invalid_field(
            context,
            "HeapLength",
            format!("{length:#x} lacks the most significant bit"),
        ));
    }
    src.read_slice((length & !HIGH_BIT) as usize)
}

/// Writes a `HeapLength` and the heap.
pub(crate) fn write_heap(dst: &mut WriteBuf, heap: &[u8]) {
    // A HeapBuilder never grows past 31 bits.
    dst.write_u32(heap.len() as u32 | HIGH_BIT);
    dst.write_slice(heap);
}

/// Resolves heap references of one heap (class, instance or method heap).
///
/// Unreferenced octets and garbage between items are tolerated, as [MS-WMIO] 2.3.4 requires.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeapReader<'a> {
    bytes: &'a [u8],
}

impl<'a> HeapReader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// A cursor from the item at `heap_ref` to the end of the heap.
    pub(crate) fn cursor_at(&self, context: &'static str, heap_ref: u32) -> DecodeResult<ReadCursor<'a>> {
        if heap_ref & HIGH_BIT != 0 {
            return Err(DecodeError::invalid_field(
                context,
                "HeapRef",
                format!("{heap_ref:#x} is not an offset"),
            ));
        }
        self.bytes
            .get(heap_ref as usize..)
            .filter(|rest| !rest.is_empty())
            .map(ReadCursor::new)
            .ok_or_else(|| {
                DecodeError::invalid_field(
                    context,
                    "HeapRef",
                    format!("offset {heap_ref:#x} outside of a {}-byte heap", self.bytes.len()),
                )
            })
    }

    /// Resolves a `HeapStringRef`, dictionary references included; `None` for a NULL reference.
    pub(crate) fn string(&self, context: &'static str, heap_ref: u32) -> DecodeResult<Option<String>> {
        if heap_ref == NULL_REF {
            return Ok(None);
        }
        if heap_ref & HIGH_BIT != 0 {
            let index = (heap_ref & !HIGH_BIT) as usize;
            return DICTIONARY.get(index).map(|s| Some((*s).to_owned())).ok_or_else(|| {
                DecodeError::invalid_field(
                    context,
                    "DictionaryReference",
                    format!("unknown dictionary entry {index}"),
                )
            });
        }
        let string = read_encoded_string(&mut self.cursor_at(context, heap_ref)?)?;
        // References can share one string: count each.
        crate::budget::spend(context, string.len())?;
        Ok(Some(string))
    }

    /// Resolves a `HeapStringRef` that must not be NULL.
    pub(crate) fn required_string(
        &self,
        context: &'static str,
        field: &'static str,
        heap_ref: u32,
    ) -> DecodeResult<String> {
        self.string(context, heap_ref)?
            .ok_or_else(|| DecodeError::invalid_field(context, field, "NULL string reference"))
    }
}

/// Builds a heap, items packed in the order they are pushed (no item is shared).
#[derive(Debug, Default, Clone)]
pub(crate) struct HeapBuilder {
    buf: WriteBuf,
}

impl HeapBuilder {
    const CTX: &'static str = "Heap";

    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn next_ref(&self, size: usize) -> EncodeResult<u32> {
        let offset = self.buf.len();
        if offset.saturating_add(size) >= HIGH_BIT as usize {
            return Err(EncodeError::invalid_field(
                Self::CTX,
                "HeapLength",
                "the heap exceeds 31 bits",
            ));
        }
        Ok(offset as u32)
    }

    /// Appends an item and returns its `HeapRef`.
    pub(crate) fn push(&mut self, item: &[u8]) -> EncodeResult<u32> {
        let heap_ref = self.next_ref(item.len())?;
        self.buf.write_slice(item);
        Ok(heap_ref)
    }

    /// Reserves `size` zeroed octets for an item that is patched once the items it references are pushed.
    pub(crate) fn reserve(&mut self, size: usize) -> EncodeResult<u32> {
        let heap_ref = self.next_ref(size)?;
        self.buf.write_zeroes(size);
        Ok(heap_ref)
    }

    /// Overwrites a reserved item.
    pub(crate) fn patch(&mut self, heap_ref: u32, item: &[u8]) {
        let start = heap_ref as usize;
        self.buf.as_mut_slice()[start..start + item.len()].copy_from_slice(item);
    }

    /// Returns the `HeapStringRef` of `s`: a `DictionaryReference` for a dictionary string, otherwise a
    /// new Encoded-String item.
    pub(crate) fn push_string(&mut self, s: &str) -> EncodeResult<u32> {
        if let Some(index) = dictionary_index(s) {
            return Ok(HIGH_BIT | index);
        }
        self.push_plain_string(s)
    }

    /// Appends `s` as an Encoded-String, also when the dictionary has it: Windows refuses an object with a
    /// `DictionaryReference` for a value.
    pub(crate) fn push_plain_string(&mut self, s: &str) -> EncodeResult<u32> {
        let mut item = WriteBuf::with_capacity(crate::string::encoded_len(s));
        write_encoded_string(&mut item, s);
        self.push(item.as_slice())
    }

    /// Returns the `HeapStringRef` of an optional string: NULL for `None`.
    pub(crate) fn push_opt_string(&mut self, s: Option<&str>) -> EncodeResult<u32> {
        s.map_or(Ok(NULL_REF), |s| self.push_string(s))
    }

    pub(crate) fn into_inner(self) -> Vec<u8> {
        self.buf.into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_and_dictionary() {
        let mut heap = HeapBuilder::new();
        assert_eq!(heap.push_string("Base").unwrap(), 0);
        assert_eq!(heap.push_string("CIMTYPE").unwrap(), 0x8000_000A);
        assert_eq!(heap.push_string("Id").unwrap(), 6);
        assert_eq!(heap.push_opt_string(None).unwrap(), NULL_REF);
        let bytes = heap.into_inner();
        let reader = HeapReader::new(&bytes);
        assert_eq!(reader.string("t", 0).unwrap().as_deref(), Some("Base"));
        assert_eq!(reader.string("t", 6).unwrap().as_deref(), Some("Id"));
        assert_eq!(reader.string("t", 0x8000_0007).unwrap().as_deref(), Some("dynamic"));
        assert_eq!(reader.string("t", NULL_REF).unwrap(), None);
        assert!(reader.string("t", 0x8000_0020).is_err());
        assert!(reader.string("t", 10).is_err());
        assert!(reader.required_string("t", "f", NULL_REF).is_err());
    }

    #[test]
    fn reserve_and_patch() {
        let mut heap = HeapBuilder::new();
        let slot = heap.reserve(4).unwrap();
        let s = heap.push_string("x").unwrap();
        heap.patch(slot, &s.to_le_bytes());
        assert_eq!(heap.into_inner(), [4, 0, 0, 0, 0x00, b'x', 0x00]);
    }

    #[test]
    fn heap_length() {
        let mut buf = WriteBuf::new();
        write_heap(&mut buf, &[1, 2]);
        assert_eq!(buf.as_slice(), [2, 0, 0, 0x80, 1, 2]);
        let mut cursor = ReadCursor::new(buf.as_slice());
        assert_eq!(read_heap("t", &mut cursor).unwrap(), [1, 2]);
        assert!(read_heap("t", &mut ReadCursor::new(&[2, 0, 0, 0, 1, 2])).is_err());
    }
}
