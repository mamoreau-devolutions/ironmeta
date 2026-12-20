#![doc = include_str!("../README.md")]

pub mod ber;
mod cursor;
mod error;

pub use ber::{Tag, TagClass};
pub use cursor::{ReadCursor, WriteBuf};
pub use error::{DecodeError, DecodeErrorKind, DecodeResult, EncodeError, EncodeResult};

/// A type that can be encoded into its BER wire representation.
pub trait Encode {
    /// Appends the wire representation of `self` to `dst`.
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()>;

    /// Returns a stable name for the encoded structure, used in error messages.
    fn name(&self) -> &'static str;

    /// Returns the number of bytes [`Encode::encode`] is expected to write, when cheaply known.
    fn size_hint(&self) -> usize {
        0
    }
}

/// A type that can be decoded from its BER wire representation.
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

/// Converts a length to `i64` for an `INTEGER`, or fails with an encode error naming `field`.
pub fn int_from_len(context: &'static str, field: &'static str, len: usize) -> EncodeResult<i64> {
    i64::try_from(len).map_err(|_| EncodeError::invalid_field(context, field, "does not fit an INTEGER"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Flag(bool);

    impl Encode for Flag {
        fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
            dst.write_boolean(Tag::BOOLEAN, self.0);
            Ok(())
        }

        fn name(&self) -> &'static str {
            "Flag"
        }

        fn size_hint(&self) -> usize {
            3
        }
    }

    impl Decode<'_> for Flag {
        fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
            src.read_boolean(Tag::BOOLEAN).map(Flag)
        }
    }

    #[test]
    fn encode_decode_helpers() {
        let bytes = encode_vec(&Flag(true)).unwrap();
        assert_eq!(bytes, [0x01, 0x01, 0xFF]);
        assert!(decode_exact::<Flag>(&bytes).unwrap().0);
        assert!(decode_exact::<Flag>(&[0x01, 0x01, 0x00, 0x00]).is_err());
        assert_eq!(int_from_len("t", "f", 7).unwrap(), 7);
    }

    #[test]
    fn truncated_errors() {
        let err = DecodeError::not_enough_bytes("t", 1, 2);
        assert!(err.is_incomplete());
        assert!(!err.clone().into_truncated().is_incomplete());
        assert!(err.to_string().contains("not enough bytes"));
    }
}
