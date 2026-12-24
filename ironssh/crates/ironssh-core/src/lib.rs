#![doc = include_str!("../README.md")]

mod cursor;
mod debug;
mod error;
mod types;

pub use cursor::{ReadCursor, WriteBuf};
pub use debug::Size;
pub use error::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};
pub use types::{Mpint, NameList};

/// A type that can be encoded into its SSH wire representation.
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

/// A type that can be decoded from its SSH wire representation.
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
            format!("{} unexpected trailing bytes", cursor.len()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Pair(u32, String);

    impl Encode for Pair {
        fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
            dst.write_u32(self.0);
            dst.write_utf8(&self.1)
        }

        fn name(&self) -> &'static str {
            "Pair"
        }
    }

    impl Decode<'_> for Pair {
        fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
            ensure_size!(ctx: "Pair", in: src, size: 8);
            Ok(Self(src.read_u32()?, src.read_utf8()?.to_owned()))
        }
    }

    #[test]
    fn encode_decode_helpers() {
        let bytes = encode_vec(&Pair(7, "ab".to_owned())).unwrap();
        assert_eq!(bytes, [0, 0, 0, 7, 0, 0, 0, 2, b'a', b'b']);
        let pair: Pair = decode_exact(&bytes).unwrap();
        assert_eq!((pair.0, pair.1.as_str()), (7, "ab"));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_exact::<Pair>(&trailing).is_err());
        assert!(decode_exact::<Pair>(&bytes[..4]).unwrap_err().is_incomplete());
    }
}
