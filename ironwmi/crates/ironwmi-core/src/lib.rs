#![doc = include_str!("../README.md")]

mod cursor;
mod error;

pub use cursor::{ReadCursor, WriteBuf};
pub use error::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};

/// A type that can be encoded into its WMI wire representation.
pub trait Encode {
    /// Appends the wire representation of `self` to `dst`.
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()>;

    /// Returns a stable name for the encoded structure, used in error messages.
    fn name(&self) -> &'static str;

    /// Returns the exact number of bytes [`Encode::encode`] will write, when cheaply known.
    fn size_hint(&self) -> usize {
        0
    }
}

/// A type that can be decoded from its WMI wire representation.
pub trait Decode<'de>: Sized {
    /// Decodes a value from the cursor, advancing it past the consumed bytes.
    ///
    /// On error, the cursor position is unspecified.
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self>;
}

/// Encodes `value` into a freshly allocated vector.
pub fn encode_vec<T: Encode + ?Sized>(value: &T) -> EncodeResult<Vec<u8>> {
    let mut buf = WriteBuf::with_capacity(value.size_hint());
    value.encode(&mut buf)?;
    Ok(buf.into_inner())
}

/// Decodes a value from `bytes`, requiring that all bytes are consumed.
pub fn decode_exact<'de, T: Decode<'de>>(bytes: &'de [u8]) -> DecodeResult<T> {
    let mut cursor = ReadCursor::new(bytes);
    let value = T::decode(&mut cursor)?;
    if cursor.is_empty() {
        Ok(value)
    } else {
        Err(DecodeError::invalid_field(
            "decode_exact",
            "trailing data",
            "unexpected trailing bytes",
        ))
    }
}

/// Ensures that `cursor` holds at least `size` bytes, or returns a "not enough bytes" error.
#[macro_export]
macro_rules! ensure_size {
    (ctx: $ctx:expr, in: $cursor:expr, size: $size:expr) => {{
        let received = $cursor.len();
        let expected = $size;
        if received < expected {
            return Err($crate::DecodeError::not_enough_bytes($ctx, received, expected));
        }
    }};
}

/// Encodes a string as UTF-16LE without a terminator.
pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Decodes UTF-16LE bytes; unpaired surrogates are replaced with U+FFFD.
pub fn from_utf16le(context: &'static str, bytes: &[u8]) -> DecodeResult<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(DecodeError::invalid_field(context, "string", "odd UTF-16 byte length"));
    }
    let units = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c));
    Ok(char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

/// Converts a length or an offset to the `u32` of a wire field, or fails with an encode error.
pub fn u32_field(context: &'static str, field: &'static str, value: usize) -> EncodeResult<u32> {
    u32::try_from(value)
        .map_err(|_| EncodeError::invalid_field(context, field, format!("{value} does not fit in 32 bits")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_roundtrip() {
        let bytes = utf16le("root\\cimv2 é€");
        assert_eq!(from_utf16le("test", &bytes).unwrap(), "root\\cimv2 é€");
        assert!(from_utf16le("test", &[0x41]).is_err());
    }

    #[test]
    fn exact_decoding() {
        #[derive(Debug)]
        struct Byte(u8);
        impl<'de> Decode<'de> for Byte {
            fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
                Ok(Self(src.read_u8()?))
            }
        }
        assert_eq!(decode_exact::<Byte>(&[7]).unwrap().0, 7);
        assert!(decode_exact::<Byte>(&[7, 8]).is_err());
        assert!(decode_exact::<Byte>(&[]).unwrap_err().is_incomplete());
    }

    #[test]
    fn u32_fields() {
        assert_eq!(u32_field("t", "f", 12).unwrap(), 12);
        assert!(u32_field("t", "f", usize::MAX).is_err());
    }
}
