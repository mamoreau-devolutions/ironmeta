//! Primitive types (\[C706\] 14.2), and the impls that forward to an inner type.

use ironmsrpc_core::Uuid;

use crate::{DecodeResult, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType};

macro_rules! primitive {
    ($ty:ty, $align:expr, $write:ident, $read:ident) => {
        impl NdrType for $ty {
            fn alignment(_: NdrSyntax) -> usize {
                $align
            }
        }

        impl NdrEncode for $ty {
            fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
                e.$write(*self);
                Ok(())
            }
        }

        impl NdrDecode for $ty {
            fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
                d.$read()
            }
        }
    };
}

primitive!(u8, 1, write_u8, read_u8);
primitive!(i8, 1, write_i8, read_i8);
primitive!(bool, 1, write_bool, read_bool);
primitive!(u16, 2, write_u16, read_u16);
primitive!(i16, 2, write_i16, read_i16);
primitive!(u32, 4, write_u32, read_u32);
primitive!(i32, 4, write_i32, read_i32);
primitive!(u64, 8, write_u64, read_u64);
primitive!(i64, 8, write_i64, read_i64);
primitive!(f32, 4, write_f32, read_f32);
primitive!(f64, 8, write_f64, read_f64);

/// An enumerated value (`enum` in IDL): 16 bits in NDR, 32 bits in NDR64.
///
/// Enumerations declared `[v1_enum]` are 32 bits in both; use `u32` for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct NdrEnum(pub u16);

impl NdrType for NdrEnum {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.enum_size()
    }
}

impl NdrEncode for NdrEnum {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_enum(self.0);
        Ok(())
    }
}

impl NdrDecode for NdrEnum {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        d.read_enum().map(Self)
    }
}

/// A type that can be the discriminant of a union (see [`ndr_union!`](crate::ndr_union)).
pub trait NdrDiscriminant: NdrEncode + NdrDecode + Copy {
    fn to_u64(self) -> u64;

    /// The discriminant of value `value`, if it fits.
    fn from_u64(value: u64) -> Option<Self>;
}

macro_rules! discriminant {
    ($($ty:ty),*) => {
        $(
            impl NdrDiscriminant for $ty {
                fn to_u64(self) -> u64 {
                    u64::from(self)
                }

                fn from_u64(value: u64) -> Option<Self> {
                    Self::try_from(value).ok()
                }
            }
        )*
    };
}

discriminant!(u8, u16, u32, u64);

impl NdrDiscriminant for NdrEnum {
    fn to_u64(self) -> u64 {
        u64::from(self.0)
    }

    fn from_u64(value: u64) -> Option<Self> {
        u16::try_from(value).ok().map(Self)
    }
}

/// The empty arm of a union.
impl NdrType for () {
    fn alignment(_: NdrSyntax) -> usize {
        1
    }
}

impl NdrEncode for () {
    fn encode_inline(&self, _: &mut NdrEncoder) -> EncodeResult<()> {
        Ok(())
    }
}

impl NdrDecode for () {
    fn decode_inline(_: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(())
    }
}

/// A UUID is the structure `{ unsigned long; unsigned short; unsigned short; byte[8]; }`.
impl NdrType for Uuid {
    fn alignment(_: NdrSyntax) -> usize {
        4
    }
}

impl NdrEncode for Uuid {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_u32(self.data1);
        e.write_u16(self.data2);
        e.write_u16(self.data3);
        e.write_bytes(&self.data4);
        Ok(())
    }
}

impl NdrDecode for Uuid {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            data1: d.read_u32()?,
            data2: d.read_u16()?,
            data3: d.read_u16()?,
            data4: d.read_bytes(8)?.try_into().unwrap_or_default(),
        })
    }
}

/// A box is marshaled as its content; it makes recursive types (linked lists, trees) possible.
impl<T: NdrType + ?Sized> NdrType for Box<T> {
    const CONFORMANT: bool = T::CONFORMANT;

    fn alignment(syntax: NdrSyntax) -> usize {
        T::alignment(syntax)
    }
}

impl<T: NdrEncode + ?Sized> NdrEncode for Box<T> {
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

impl<T: NdrDecode> NdrDecode for Box<T> {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        T::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        T::decode_inline(d).map(Box::new)
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        (**self).decode_deferred(d)
    }
}
