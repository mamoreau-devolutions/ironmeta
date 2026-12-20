#![doc = include_str!("../README.md")]

mod cursor;
mod error;
mod uuid;

pub use cursor::{ReadCursor, WriteBuf};
pub use error::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};
pub use uuid::Uuid;

/// A type that can be encoded into its wire representation.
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

/// A type that can be decoded from its wire representation.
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

/// Rounds `value` up to the next multiple of `align` (a power of two).
pub const fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

/// Converts a length to `u16`, for the 16-bit length fields of the PDUs.
pub fn len_u16(context: &'static str, field: &'static str, len: usize) -> EncodeResult<u16> {
    u16::try_from(len).map_err(|_| EncodeError::invalid_field(context, field, format!("{len} does not fit in 16 bits")))
}

/// Converts a length to `u32`.
pub fn len_u32(context: &'static str, field: &'static str, len: usize) -> EncodeResult<u32> {
    u32::try_from(len).map_err(|_| EncodeError::invalid_field(context, field, format!("{len} does not fit in 32 bits")))
}

/// Converts a length to `u8`, for the 8-bit element counts of the PDUs.
pub fn len_u8(context: &'static str, field: &'static str, len: usize) -> EncodeResult<u8> {
    u8::try_from(len).map_err(|_| EncodeError::invalid_field(context, field, format!("{len} does not fit in 8 bits")))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_roundtrip() {
        let bytes = utf16le("\\PIPE\\lsarpc ï");
        assert_eq!(from_utf16le("test", &bytes).unwrap(), "\\PIPE\\lsarpc ï");
        assert!(from_utf16le("test", &[0x41]).is_err());
    }

    #[test]
    fn alignment() {
        assert_eq!(align_up(0, 8), 0);
        assert_eq!(align_up(1, 8), 8);
        assert_eq!(align_up(8, 8), 8);
        assert_eq!(align_up(13, 4), 16);
    }

    #[test]
    fn lengths() {
        assert_eq!(len_u16("t", "f", 65535).unwrap(), 65535);
        assert!(len_u16("t", "f", 65536).is_err());
        assert!(len_u8("t", "f", 256).is_err());
        assert_eq!(len_u32("t", "f", 7).unwrap(), 7);
    }

    #[derive(Debug)]
    struct Pair(u16, u16);

    impl Encode for Pair {
        fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
            dst.write_u16(self.0);
            dst.write_u16(self.1);
            Ok(())
        }

        fn name(&self) -> &'static str {
            "Pair"
        }

        fn size_hint(&self) -> usize {
            4
        }
    }

    impl Decode<'_> for Pair {
        fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
            ensure_size!(ctx: "Pair", in: src, size: 4);
            Ok(Self(src.read_u16()?, src.read_u16()?))
        }
    }

    #[test]
    fn encode_decode_helpers() {
        let bytes = encode_vec(&Pair(1, 2)).unwrap();
        assert_eq!(bytes, [1, 0, 2, 0]);
        let pair: Pair = decode_exact(&bytes).unwrap();
        assert_eq!((pair.0, pair.1), (1, 2));
        assert!(decode_exact::<Pair>(&[1, 0, 2, 0, 3]).is_err());
        assert!(decode_exact::<Pair>(&[1, 0, 2]).unwrap_err().is_incomplete());
    }
}
