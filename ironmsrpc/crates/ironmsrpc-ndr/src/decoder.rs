use std::any::Any;
use std::collections::HashMap;

use ironmsrpc_core::{DecodeError, DecodeResult, ReadCursor};

use crate::{NdrDecode, NdrSyntax};

/// Reads NDR-encoded stub data.
///
/// Alignment is relative to the start of the decoder, which is the start of the stub data.
#[derive(Debug)]
pub struct NdrDecoder<'a> {
    src: ReadCursor<'a>,
    syntax: NdrSyntax,
    /// Maximum counts read ahead of a conformant structure, waiting for its conformant array.
    conformance: Vec<usize>,
    /// Referents of the full pointers decoded so far, by referent ID.
    full_pointers: HashMap<u64, Box<dyn Any>>,
}

macro_rules! read_aligned {
    ($name:ident, $ty:ty, $read:ident, $align:expr) => {
        #[doc = concat!("Reads a `", stringify!($ty), "`, aligned to ", stringify!($align), " bytes.")]
        pub fn $name(&mut self) -> DecodeResult<$ty> {
            self.align($align)?;
            self.src.$read()
        }
    };
}

impl<'a> NdrDecoder<'a> {
    const CTX: &'static str = "NdrDecoder";

    pub fn new(syntax: NdrSyntax, bytes: &'a [u8]) -> Self {
        Self {
            src: ReadCursor::new(bytes),
            syntax,
            conformance: Vec::new(),
            full_pointers: HashMap::new(),
        }
    }

    pub const fn syntax(&self) -> NdrSyntax {
        self.syntax
    }

    pub const fn is_ndr64(&self) -> bool {
        matches!(self.syntax, NdrSyntax::Ndr64)
    }

    /// Number of bytes consumed so far.
    pub const fn pos(&self) -> usize {
        self.src.pos()
    }

    /// The bytes left to read.
    pub fn remaining(&self) -> &'a [u8] {
        self.src.remaining()
    }

    /// Decodes a complete value: its hoisted conformance, its inline representation and the referents of its
    /// embedded pointers. This is how a top-level parameter is unmarshaled.
    pub fn read_value<T: NdrDecode>(&mut self) -> DecodeResult<T> {
        T::decode_conformance(self)?;
        let mut value = T::decode_inline(self)?;
        value.decode_deferred(self)?;
        Ok(value)
    }

    /// Skips the padding up to the next multiple of `align` (a power of two).
    pub fn align(&mut self, align: usize) -> DecodeResult<()> {
        self.src.align(align)
    }

    /// Aligns to `align` in NDR64 only.
    pub fn align_ndr64(&mut self, align: usize) -> DecodeResult<()> {
        if self.is_ndr64() { self.align(align) } else { Ok(()) }
    }

    /// Reads raw bytes, without alignment.
    pub fn read_bytes(&mut self, len: usize) -> DecodeResult<&'a [u8]> {
        self.src.read_slice(len)
    }

    pub fn read_u8(&mut self) -> DecodeResult<u8> {
        self.src.read_u8()
    }

    pub fn read_i8(&mut self) -> DecodeResult<i8> {
        self.src.read_i8()
    }

    /// Reads an NDR `boolean`: any nonzero byte is `true`.
    pub fn read_bool(&mut self) -> DecodeResult<bool> {
        Ok(self.src.read_u8()? != 0)
    }

    read_aligned!(read_u16, u16, read_u16, 2);
    read_aligned!(read_i16, i16, read_i16, 2);
    read_aligned!(read_u32, u32, read_u32, 4);
    read_aligned!(read_i32, i32, read_i32, 4);
    read_aligned!(read_u64, u64, read_u64, 8);
    read_aligned!(read_i64, i64, read_i64, 8);
    read_aligned!(read_f32, f32, read_f32, 4);
    read_aligned!(read_f64, f64, read_f64, 8);

    /// Reads an enumerated value: 16 bits in NDR, 32 bits in NDR64.
    pub fn read_enum(&mut self) -> DecodeResult<u16> {
        if self.is_ndr64() {
            let value = self.read_u32()?;
            u16::try_from(value)
                .map_err(|_| DecodeError::invalid_field(Self::CTX, "enum", format!("{value} does not fit in 16 bits")))
        } else {
            self.read_u16()
        }
    }

    /// Reads an array maximum count, offset or actual count: 32 bits in NDR, 64 bits in NDR64.
    pub fn read_count(&mut self) -> DecodeResult<usize> {
        let count = if self.is_ndr64() {
            self.read_u64()?
        } else {
            u64::from(self.read_u32()?)
        };
        usize::try_from(count)
            .map_err(|_| DecodeError::invalid_field(Self::CTX, "count", format!("{count} is too large")))
    }

    /// Checks that `count` elements can be in the input, so that a forged count cannot make the decoder
    /// allocate or loop beyond the size of the stub. Every element takes at least one byte.
    pub fn check_count(&self, count: usize) -> DecodeResult<()> {
        if count > self.src.len() {
            Err(DecodeError::not_enough_bytes(Self::CTX, self.src.len(), count))
        } else {
            Ok(())
        }
    }

    /// Reads the representation of a pointer: its referent ID, 0 for a null pointer.
    pub fn read_pointer(&mut self) -> DecodeResult<u64> {
        if self.is_ndr64() {
            self.read_u64()
        } else {
            Ok(u64::from(self.read_u32()?))
        }
    }

    /// Records a maximum count read in front of a conformant structure (see [`crate::NdrDecode::decode_conformance`]).
    pub fn push_conformance(&mut self, max_count: usize) {
        self.conformance.push(max_count);
    }

    /// Takes the maximum count recorded by [`NdrDecoder::push_conformance`].
    pub fn pop_conformance(&mut self) -> DecodeResult<usize> {
        self.conformance.pop().ok_or_else(|| {
            DecodeError::invalid_field(Self::CTX, "conformance", "conformant array without a maximum count")
        })
    }

    pub(crate) fn full_pointer<T: Clone + 'static>(&self, referent_id: u64) -> DecodeResult<Option<T>> {
        match self.full_pointers.get(&referent_id) {
            None => Ok(None),
            Some(value) => value.downcast_ref::<T>().cloned().map(Some).ok_or_else(|| {
                DecodeError::invalid_field(
                    Self::CTX,
                    "referent ID",
                    format!("full pointer {referent_id:#x} aliases a referent of another type"),
                )
            }),
        }
    }

    pub(crate) fn insert_full_pointer<T: Clone + 'static>(&mut self, referent_id: u64, value: &T) {
        self.full_pointers.insert(referent_id, Box::new(value.clone()));
    }
}
