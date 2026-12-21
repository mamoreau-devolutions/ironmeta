//! Pointers (\[C706\] 14.3.10 to 14.3.12, [MS-RPCE] 2.2.5.3.5).
//!
//! - A *top-level reference* pointer (`[in, ref] T*`, `[out] T*`) has no representation: marshal `T` itself.
//! - A *unique* pointer is an `Option<T>`: a referent ID (0 for null), then the referent.
//! - An *embedded reference* pointer is a [`Ref<T>`]: a non-null referent ID, then the referent.
//! - A *full* pointer is a [`Full<T>`]: like a unique pointer, but two full pointers may share a referent.
//!
//! The referent of a pointer embedded in a structure, a union or an array is deferred: it is written after the
//! whole construct, in the order of the pointers, depth first. The referent of a top-level pointer immediately
//! follows its referent ID, which is what [`NdrEncoder::write_value`] does.

use crate::{
    DecodeError, DecodeResult, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType,
};

/// A unique pointer.
impl<T> NdrType for Option<T> {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl<T: NdrEncode> NdrEncode for Option<T> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_pointer(self.is_some());
        Ok(())
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        match self {
            Some(referent) => e.write_value(referent),
            None => Ok(()),
        }
    }
}

impl<T: NdrDecode + Default> NdrDecode for Option<T> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok((d.read_pointer()? != 0).then(T::default))
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        if let Some(referent) = self {
            *referent = d.read_value()?;
        }
        Ok(())
    }
}

/// An embedded reference pointer: never null, but represented by a referent ID like a unique pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Ref<T>(pub T);

impl<T> NdrType for Ref<T> {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl<T: NdrEncode> NdrEncode for Ref<T> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_pointer(true);
        Ok(())
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_value(&self.0)
    }
}

impl<T: NdrDecode + Default> NdrDecode for Ref<T> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        if d.read_pointer()? == 0 {
            return Err(DecodeError::invalid_field(
                "Ref",
                "referent ID",
                "null reference pointer",
            ));
        }
        Ok(Self(T::default()))
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        self.0 = d.read_value()?;
        Ok(())
    }
}

/// A full pointer (`[ptr]`).
///
/// When decoding, a referent ID seen before refers to the same referent, which is not transmitted again: the
/// pointer gets a copy of it. When encoding, every non-null pointer gets its own referent ID (NDR lets a
/// sender not detect aliasing).
#[derive(Debug, Clone, Default)]
pub struct Full<T> {
    value: Option<T>,
    /// Referent ID read by the inline phase, consumed by the deferred phase.
    referent_id: u64,
}

impl<T> Full<T> {
    pub const fn new(value: Option<T>) -> Self {
        Self { value, referent_id: 0 }
    }

    pub const fn null() -> Self {
        Self::new(None)
    }

    pub const fn get(&self) -> Option<&T> {
        self.value.as_ref()
    }

    pub fn into_inner(self) -> Option<T> {
        self.value
    }
}

impl<T> From<Option<T>> for Full<T> {
    fn from(value: Option<T>) -> Self {
        Self::new(value)
    }
}

impl<T: PartialEq> PartialEq for Full<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Eq> Eq for Full<T> {}

impl<T> NdrType for Full<T> {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl<T: NdrEncode> NdrEncode for Full<T> {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.value.encode_inline(e)
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.value.encode_deferred(e)
    }
}

impl<T: NdrDecode + Clone + 'static> NdrDecode for Full<T> {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            value: None,
            referent_id: d.read_pointer()?,
        })
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let id = core::mem::take(&mut self.referent_id);
        if id == 0 {
            return Ok(());
        }
        self.value = Some(match d.full_pointer::<T>(id)? {
            Some(referent) => referent,
            None => {
                let start = d.pos();
                let referent: T = d.read_value()?;
                d.insert_full_pointer(id, &referent, d.pos() - start);
                referent
            }
        });
        Ok(())
    }
}
