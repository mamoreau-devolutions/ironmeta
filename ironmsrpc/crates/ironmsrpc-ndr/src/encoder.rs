use ironmsrpc_core::{EncodeError, EncodeResult, WriteBuf};

use crate::{NdrEncode, NdrSyntax};

/// First referent ID, and the step between two of them, as the Microsoft stubs number them.
const FIRST_REFERENT_ID: u32 = 0x0002_0000;
const REFERENT_ID_STEP: u32 = 4;

/// Writes NDR-encoded stub data.
///
/// Alignment is relative to the start of the encoder, which is the start of the stub data.
#[derive(Debug, Clone)]
pub struct NdrEncoder {
    buf: WriteBuf,
    syntax: NdrSyntax,
    next_referent_id: u32,
}

macro_rules! write_aligned {
    ($name:ident, $ty:ty, $write:ident, $align:expr) => {
        #[doc = concat!("Writes a `", stringify!($ty), "`, aligned to ", stringify!($align), " bytes.")]
        pub fn $name(&mut self, value: $ty) {
            self.align($align);
            self.buf.$write(value);
        }
    };
}

impl NdrEncoder {
    const CTX: &'static str = "NdrEncoder";

    pub fn new(syntax: NdrSyntax) -> Self {
        Self {
            buf: WriteBuf::new(),
            syntax,
            next_referent_id: FIRST_REFERENT_ID,
        }
    }

    pub const fn syntax(&self) -> NdrSyntax {
        self.syntax
    }

    pub const fn is_ndr64(&self) -> bool {
        matches!(self.syntax, NdrSyntax::Ndr64)
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }

    /// Takes what was written, up to a multiple of `multiple` bytes, keeping the rest and the referent IDs.
    pub(crate) fn take_prefix(&mut self, multiple: usize) -> Vec<u8> {
        let mut bytes = core::mem::replace(&mut self.buf, WriteBuf::new()).into_inner();
        let tail = bytes.split_off(bytes.len() - bytes.len() % multiple);
        self.buf.write_slice(&tail);
        bytes
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf.into_inner()
    }

    /// Encodes a complete value: the conformance NDR hoists in front of it, its inline representation and the
    /// referents of its embedded pointers. This is how a top-level parameter is marshaled.
    pub fn write_value<T: NdrEncode + ?Sized>(&mut self, value: &T) -> EncodeResult<()> {
        value.encode_conformance(self)?;
        value.encode_inline(self)?;
        value.encode_deferred(self)
    }

    /// Writes zero bytes up to the next multiple of `align` (a power of two).
    pub fn align(&mut self, align: usize) {
        self.buf.align(align);
    }

    /// Aligns to `align` in NDR64 only, as NDR64 does for the trailing gap of structures and the arms of unions.
    pub fn align_ndr64(&mut self, align: usize) {
        if self.is_ndr64() {
            self.align(align);
        }
    }

    /// Writes raw bytes, without alignment.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.write_slice(bytes);
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.write_u8(value);
    }

    pub fn write_i8(&mut self, value: i8) {
        self.buf.write_i8(value);
    }

    /// Writes an NDR `boolean` (one byte, 0 or 1).
    pub fn write_bool(&mut self, value: bool) {
        self.buf.write_u8(u8::from(value));
    }

    write_aligned!(write_u16, u16, write_u16, 2);
    write_aligned!(write_i16, i16, write_i16, 2);
    write_aligned!(write_u32, u32, write_u32, 4);
    write_aligned!(write_i32, i32, write_i32, 4);
    write_aligned!(write_u64, u64, write_u64, 8);
    write_aligned!(write_i64, i64, write_i64, 8);
    write_aligned!(write_f32, f32, write_f32, 4);
    write_aligned!(write_f64, f64, write_f64, 8);

    /// Writes an enumerated value: 16 bits in NDR, 32 bits in NDR64 (`[v1_enum]` types are plain `u32`s).
    pub fn write_enum(&mut self, value: u16) {
        if self.is_ndr64() {
            self.write_u32(u32::from(value));
        } else {
            self.write_u16(value);
        }
    }

    /// Writes an array maximum count, offset or actual count: 32 bits in NDR, 64 bits in NDR64.
    pub fn write_count(&mut self, count: usize) -> EncodeResult<()> {
        let count = u64::try_from(count)
            .map_err(|_| EncodeError::invalid_field(Self::CTX, "count", "does not fit in 64 bits"))?;
        if self.is_ndr64() {
            self.write_u64(count);
        } else {
            let count = u32::try_from(count)
                .map_err(|_| EncodeError::invalid_field(Self::CTX, "count", "does not fit in 32 bits"))?;
            self.write_u32(count);
        }
        Ok(())
    }

    /// Writes the representation of a pointer: a fresh referent ID, or 0 for a null pointer.
    pub fn write_pointer(&mut self, non_null: bool) {
        let id = if non_null {
            let id = self.next_referent_id;
            self.next_referent_id = self.next_referent_id.wrapping_add(REFERENT_ID_STEP);
            id
        } else {
            0
        };
        if self.is_ndr64() {
            self.write_u64(u64::from(id));
        } else {
            self.write_u32(id);
        }
    }
}
