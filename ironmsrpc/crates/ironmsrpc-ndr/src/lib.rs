#![doc = include_str!("../README.md")]

mod array;
mod decoder;
mod encoder;
mod extra;
mod macros;
mod pointer;
mod primitive;
mod stream;
mod string;
mod types;

pub use array::{ConformantVaryingArray, VaryingArray};
pub use decoder::NdrDecoder;
pub use encoder::NdrEncoder;
pub use extra::{MultiConformantArray, MultiConformantVaryingArray, Pipe, RangeValue, Ranged};
use ironmsrpc_core::Uuid;
pub use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};
pub use pointer::{Full, Ref};
pub use primitive::{NdrDiscriminant, NdrEnum};
pub use stream::{PipeRead, StreamDecoder};
pub use string::{AnsiString, RpcUnicodeString, WideString};
pub use types::{ContextHandle, RpcSid};

/// The transfer syntaxes this crate implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NdrSyntax {
    /// NDR 2.0 (\[C706\] chapter 14), 32-bit counts and pointers.
    #[default]
    Ndr20,
    /// NDR64 ([MS-RPCE] 2.2.5): 64-bit counts and pointers, 32-bit enums, padded structures.
    Ndr64,
}

impl NdrSyntax {
    /// UUID of the NDR 2.0 transfer syntax, `8a885d04-1ceb-11c9-9fe8-08002b104860` (version 2).
    pub const NDR20_UUID: Uuid = Uuid::new(
        0x8A88_5D04,
        0x1CEB,
        0x11C9,
        [0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60],
    );
    /// Version of the NDR 2.0 transfer syntax.
    pub const NDR20_VERSION: u32 = 2;
    /// UUID of the NDR64 transfer syntax, `71710533-beba-4937-8319-b5dbef9ccc36` (version 1).
    pub const NDR64_UUID: Uuid = Uuid::new(
        0x7171_0533,
        0xBEBA,
        0x4937,
        [0x83, 0x19, 0xB5, 0xDB, 0xEF, 0x9C, 0xCC, 0x36],
    );
    /// Version of the NDR64 transfer syntax.
    pub const NDR64_VERSION: u32 = 1;

    /// The UUID and version that identify this transfer syntax in a presentation context.
    pub const fn id(self) -> (Uuid, u32) {
        match self {
            Self::Ndr20 => (Self::NDR20_UUID, Self::NDR20_VERSION),
            Self::Ndr64 => (Self::NDR64_UUID, Self::NDR64_VERSION),
        }
    }

    /// The transfer syntax a presentation context names, if this crate implements it.
    pub fn from_id(uuid: Uuid, version: u32) -> Option<Self> {
        [Self::Ndr20, Self::Ndr64]
            .into_iter()
            .find(|syntax| syntax.id() == (uuid, version))
    }

    /// Size and alignment of a pointer, and of array counts and offsets.
    pub const fn pointer_size(self) -> usize {
        match self {
            Self::Ndr20 => 4,
            Self::Ndr64 => 8,
        }
    }

    /// Size and alignment of an enumerated value.
    pub const fn enum_size(self) -> usize {
        match self {
            Self::Ndr20 => 2,
            Self::Ndr64 => 4,
        }
    }
}

/// What the encoder and the decoder of a type need to know about its representation.
pub trait NdrType {
    /// Whether the type is, or ends with, a conformant array.
    ///
    /// NDR moves the maximum count of such an array to the front of the outermost structure that contains it
    /// (see [`NdrEncode::encode_conformance`]).
    const CONFORMANT: bool = false;

    /// Alignment of the inline representation, the largest alignment of its members.
    fn alignment(syntax: NdrSyntax) -> usize;
}

/// A type that NDR can marshal.
///
/// A value is written in up to three parts, in this order: its hoisted conformance, its inline representation,
/// and the deferred referents of its embedded pointers. [`NdrEncoder::write_value`] writes all three; the parts
/// are separate so that a structure can write the conformance of its trailing array first, and the referents of
/// all its members after all its members.
pub trait NdrEncode: NdrType {
    /// Writes the maximum count of a trailing conformant array, which NDR places in front of the structure.
    ///
    /// Only conformant types (and structures ending with one) write anything.
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let _ = e;
        Ok(())
    }

    /// Writes the inline representation: primitives, the referent IDs of pointers, the elements of arrays.
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()>;

    /// Writes the referents of embedded pointers, depth first, in the order of the pointers.
    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let _ = e;
        Ok(())
    }
}

/// A type that NDR can unmarshal; the mirror of [`NdrEncode`].
///
/// The inline phase of a pointer only learns whether the pointer is null. Pointer types therefore build a
/// `Default` placeholder for their referent during [`NdrDecode::decode_inline`] and fill it during
/// [`NdrDecode::decode_deferred`], which is why pointer referents must implement [`Default`].
pub trait NdrDecode: NdrType + Sized {
    /// Reads the hoisted maximum count of a trailing conformant array, with [`NdrDecoder::push_conformance`].
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let _ = d;
        Ok(())
    }

    /// Reads the inline representation.
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self>;

    /// Reads the referents of the embedded pointers.
    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let _ = d;
        Ok(())
    }
}

impl<T: NdrType + ?Sized> NdrType for &T {
    const CONFORMANT: bool = T::CONFORMANT;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax)
    }
}

impl<T: NdrEncode + ?Sized> NdrEncode for &T {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        (**self).encode_conformance(e)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        (**self).encode_inline(e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        (**self).encode_deferred(e)
    }
}

/// Encodes one value (a structure, or a single parameter) as stub data.
pub fn encode<T: NdrEncode + ?Sized>(syntax: NdrSyntax, value: &T) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(value)?;
    Ok(e.into_inner())
}

/// Decodes one value from stub data, requiring that only alignment padding follows it.
pub fn decode<T: NdrDecode>(syntax: NdrSyntax, bytes: &[u8]) -> DecodeResult<T> {
    let mut d = NdrDecoder::new(syntax, bytes);
    let value = d.read_value()?;
    if d.remaining().iter().any(|&b| b != 0) || d.remaining().len() >= 8 {
        return Err(DecodeError::invalid_field(
            "ndr::decode",
            "trailing data",
            "unexpected trailing bytes",
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
