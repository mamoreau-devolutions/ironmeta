//! The C structures that some methods carry as bytes: little-endian, each member aligned to its size, enumerations
//! of 4 bytes. This is not NDR.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};

use crate::text::{FileTime, FixedPassword, FixedText};

pub(crate) const fn align_up(offset: usize, align: usize) -> usize {
    offset.next_multiple_of(align)
}

/// Reads members one after the other. The offsets, and so the padding, count from the start of its bytes.
pub struct StructReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> StructReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn align(&mut self, align: usize) {
        self.position = align_up(self.position, align);
    }

    pub(crate) fn take(&mut self, length: usize) -> DecodeResult<&'a [u8]> {
        let end = self.position.saturating_add(length);
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| DecodeError::not_enough_bytes("C structure", self.bytes.len(), end))?;
        self.position = end;
        Ok(bytes)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> DecodeResult<[u8; N]> {
        let bytes = self.take(N)?;
        <[u8; N]>::try_from(bytes).map_err(|_| DecodeError::not_enough_bytes("C structure", bytes.len(), N))
    }
}

/// A C type: its size, its alignment, and how to read and write it.
pub trait CStruct: Sized {
    /// `sizeof`.
    const SIZE: usize;
    const ALIGN: usize;

    /// All zeros.
    fn zero() -> Self;

    fn read(r: &mut StructReader<'_>) -> DecodeResult<Self>;

    fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()>;

    /// Reads it from the start of a buffer, which may be longer: a newer server may know more members.
    fn from_bytes(bytes: &[u8]) -> DecodeResult<Self> {
        Self::read(&mut StructReader::new(bytes))
    }

    fn to_bytes(&self) -> EncodeResult<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.write(&mut out)?;
        Ok(out)
    }
}

macro_rules! number {
    ($($ty:ty),*) => { $(
        impl CStruct for $ty {
            const SIZE: usize = size_of::<$ty>();
            const ALIGN: usize = size_of::<$ty>();

            fn zero() -> Self {
                0
            }

            fn read(r: &mut StructReader<'_>) -> DecodeResult<Self> {
                r.align(Self::ALIGN);
                r.array().map(<$ty>::from_le_bytes)
            }

            fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()> {
                out.resize(align_up(out.len(), Self::ALIGN), 0);
                out.extend(self.to_le_bytes());
                Ok(())
            }
        }
    )* };
}

number!(u8, u16, i16, u32, i32, u64, i64);

impl CStruct for FileTime {
    const SIZE: usize = 8;
    const ALIGN: usize = 8;

    fn zero() -> Self {
        Self(0)
    }

    fn read(r: &mut StructReader<'_>) -> DecodeResult<Self> {
        i64::read(r).map(Self)
    }

    fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()> {
        self.0.write(out)
    }
}

impl<T: CStruct + Copy, const N: usize> CStruct for [T; N] {
    const SIZE: usize = T::SIZE * N;
    const ALIGN: usize = T::ALIGN;

    fn zero() -> Self {
        [T::zero(); N]
    }

    fn read(r: &mut StructReader<'_>) -> DecodeResult<Self> {
        let mut values = Self::zero();
        for value in &mut values {
            *value = T::read(r)?;
        }
        Ok(values)
    }

    fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()> {
        self.iter().try_for_each(|value| value.write(out))
    }
}

impl<const N: usize> CStruct for FixedText<N> {
    const SIZE: usize = 2 * N;
    const ALIGN: usize = 2;

    fn zero() -> Self {
        Self::default()
    }

    fn read(r: &mut StructReader<'_>) -> DecodeResult<Self> {
        <[u16; N]>::read(r).map(|units| Self::from_units(&units))
    }

    fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()> {
        self.to_units()?.into_iter().try_for_each(|unit| unit.write(out))
    }
}

impl<const N: usize> CStruct for FixedPassword<N> {
    const SIZE: usize = 2 * N;
    const ALIGN: usize = 2;

    fn zero() -> Self {
        Self::default()
    }

    fn read(r: &mut StructReader<'_>) -> DecodeResult<Self> {
        FixedText::<N>::read(r).map(|text| Self(text.0))
    }

    fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()> {
        FixedText::<N>(self.0.clone()).write(out)
    }
}

/// Bytes in an array of `N`, of which another member may tell how many count.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FixedBytes<const N: usize>(pub Vec<u8>);

impl<const N: usize> CStruct for FixedBytes<N> {
    const SIZE: usize = N;
    const ALIGN: usize = 1;

    fn zero() -> Self {
        Self::default()
    }

    /// All `N` bytes.
    fn read(r: &mut StructReader<'_>) -> DecodeResult<Self> {
        r.take(N).map(|bytes| Self(bytes.to_vec()))
    }

    /// Fills the rest with zeros.
    fn write(&self, out: &mut Vec<u8>) -> EncodeResult<()> {
        let rest = N.checked_sub(self.0.len()).ok_or_else(|| {
            EncodeError::invalid_field("FixedBytes", "length", format!("{} bytes in {N}", self.0.len()))
        })?;
        out.extend(&self.0);
        out.resize(out.len() + rest, 0);
        Ok(())
    }
}

/// Declares a C structure.
macro_rules! c_struct {
    ($(#[$meta:meta])* pub struct $name:ident { $( $(#[$fmeta:meta])* pub $f:ident : $t:ty ),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $( $(#[$fmeta])* pub $f: $t, )*
        }

        impl Default for $name {
            fn default() -> Self {
                <Self as $crate::cstruct::CStruct>::zero()
            }
        }

        impl $crate::cstruct::CStruct for $name {
            const SIZE: usize = {
                let mut size = 0;
                $(
                    size = $crate::cstruct::align_up(size, <$t as $crate::cstruct::CStruct>::ALIGN)
                        + <$t as $crate::cstruct::CStruct>::SIZE;
                )*
                $crate::cstruct::align_up(size, Self::ALIGN)
            };
            const ALIGN: usize = {
                let mut align = 1;
                $(
                    if <$t as $crate::cstruct::CStruct>::ALIGN > align {
                        align = <$t as $crate::cstruct::CStruct>::ALIGN;
                    }
                )*
                align
            };

            fn zero() -> Self {
                Self { $( $f: $crate::cstruct::CStruct::zero(), )* }
            }

            fn read(
                r: &mut $crate::cstruct::StructReader<'_>,
            ) -> ::ironmsrpc_core::DecodeResult<Self> {
                r.align(Self::ALIGN);
                let value = Self { $( $f: $crate::cstruct::CStruct::read(r)?, )* };
                r.align(Self::ALIGN);
                Ok(value)
            }

            fn write(&self, out: &mut Vec<u8>) -> ::ironmsrpc_core::EncodeResult<()> {
                out.resize($crate::cstruct::align_up(out.len(), Self::ALIGN), 0);
                $( $crate::cstruct::CStruct::write(&self.$f, out)?; )*
                out.resize($crate::cstruct::align_up(out.len(), Self::ALIGN), 0);
                Ok(())
            }
        }
    };
}
pub(crate) use c_struct;
