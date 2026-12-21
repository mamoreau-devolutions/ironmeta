//! BER ([X.690]) tag, length and value primitives, restricted as [RFC 4511] section 5.1 requires.
//!
//! - Only the definite form of length is accepted; the indefinite form (`0x80`) is rejected.
//! - Long-form lengths need not be minimal on input (Active Directory encodes every length on four
//!   bytes); the encoder always writes the minimal form.
//! - `OCTET STRING`s are primitive only.
//! - A `BOOLEAN` is true for any non-zero octet on input, and encoded as `0xFF`.
//!
//! [X.690]: https://www.itu.int/rec/T-REC-X.690
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-5.1

use core::fmt;

use crate::{DecodeError, DecodeResult, EncodeResult, ReadCursor, WriteBuf};

const CTX: &str = "BER";

/// The class of a BER tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagClass {
    Universal,
    Application,
    ContextSpecific,
    Private,
}

impl TagClass {
    const fn bits(self) -> u8 {
        match self {
            Self::Universal => 0x00,
            Self::Application => 0x40,
            Self::ContextSpecific => 0x80,
            Self::Private => 0xC0,
        }
    }

    const fn from_bits(byte: u8) -> Self {
        match byte & 0xC0 {
            0x00 => Self::Universal,
            0x40 => Self::Application,
            0x80 => Self::ContextSpecific,
            _ => Self::Private,
        }
    }
}

/// A BER identifier: class, primitive or constructed, and tag number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag {
    pub class: TagClass,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    pub const BOOLEAN: Self = Self::universal(1, false);
    pub const INTEGER: Self = Self::universal(2, false);
    pub const OCTET_STRING: Self = Self::universal(4, false);
    pub const NULL: Self = Self::universal(5, false);
    pub const ENUMERATED: Self = Self::universal(10, false);
    pub const SEQUENCE: Self = Self::universal(16, true);
    pub const SET: Self = Self::universal(17, true);

    pub const fn universal(number: u32, constructed: bool) -> Self {
        Self {
            class: TagClass::Universal,
            constructed,
            number,
        }
    }

    /// `[APPLICATION n]`.
    pub const fn application(number: u32, constructed: bool) -> Self {
        Self {
            class: TagClass::Application,
            constructed,
            number,
        }
    }

    /// `[n]`, a context-specific tag.
    pub const fn context(number: u32, constructed: bool) -> Self {
        Self {
            class: TagClass::ContextSpecific,
            constructed,
            number,
        }
    }

    /// Number of bytes of the encoded identifier.
    pub const fn encoded_len(self) -> usize {
        if self.number < 31 {
            1
        } else {
            let bits = 32 - self.number.leading_zeros() as usize;
            1 + bits.div_ceil(7)
        }
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.constructed { "constructed" } else { "primitive" };
        match self.class {
            TagClass::Universal => write!(f, "[UNIVERSAL {}] ({kind})", self.number),
            TagClass::Application => write!(f, "[APPLICATION {}] ({kind})", self.number),
            TagClass::ContextSpecific => write!(f, "[{}] ({kind})", self.number),
            TagClass::Private => write!(f, "[PRIVATE {}] ({kind})", self.number),
        }
    }
}

/// Number of bytes of an encoded length.
pub const fn length_len(len: usize) -> usize {
    if len < 0x80 {
        1
    } else {
        let bytes = (usize::BITS - len.leading_zeros()).div_ceil(8) as usize;
        1 + bytes
    }
}

/// Returns the total size (identifier, length and contents) of the element at the start of `bytes`.
///
/// Only the identifier and length need to be present: this is what a stream reader calls to learn how many
/// bytes to wait for, and to reject an oversized message before buffering it. Returns a "not enough bytes"
/// error while the identifier or length is incomplete.
pub fn frame_len(bytes: &[u8]) -> DecodeResult<usize> {
    let mut cursor = ReadCursor::new(bytes);
    cursor.read_tag()?;
    let len = cursor.read_length()?;
    cursor
        .pos()
        .checked_add(len)
        .ok_or_else(|| DecodeError::invalid_field(CTX, "length", "element length overflows"))
}

impl<'a> ReadCursor<'a> {
    /// Reads a BER identifier.
    pub fn read_tag(&mut self) -> DecodeResult<Tag> {
        let first = self.read_u8()?;
        let class = TagClass::from_bits(first);
        let constructed = first & 0x20 != 0;
        let mut number = u32::from(first & 0x1F);
        if number == 0x1F {
            number = 0;
            for i in 0.. {
                let byte = self.read_u8()?;
                if i == 0 && byte == 0x80 {
                    return Err(DecodeError::invalid_field(CTX, "tag", "non-minimal high tag number"));
                }
                if number > (u32::MAX >> 7) {
                    return Err(DecodeError::unsupported(CTX, "tag number larger than 32 bits"));
                }
                number = (number << 7) | u32::from(byte & 0x7F);
                if byte & 0x80 == 0 {
                    break;
                }
            }
            // X.690 8.1.2.4: the high-tag form only for numbers from 31 on.
            if number < 0x1F {
                return Err(DecodeError::invalid_field(
                    CTX,
                    "tag",
                    "high tag form for a low tag number",
                ));
            }
        }
        Ok(Tag {
            class,
            constructed,
            number,
        })
    }

    /// Returns the next identifier without consuming it.
    pub fn peek_tag(&self) -> DecodeResult<Tag> {
        let mut copy = *self;
        copy.read_tag()
    }

    /// Returns `true` when the next element has the identifier `tag` (and `false` at the end of input).
    pub fn next_is(&self, tag: Tag) -> bool {
        self.peek_tag().is_ok_and(|t| t == tag)
    }

    /// Reads a definite-form BER length.
    pub fn read_length(&mut self) -> DecodeResult<usize> {
        let first = self.read_u8()?;
        if first < 0x80 {
            return Ok(usize::from(first));
        }
        let count = usize::from(first & 0x7F);
        if count == 0 {
            return Err(DecodeError::invalid_field(
                CTX,
                "length",
                "indefinite length is not allowed in LDAP",
            ));
        }
        if count == 0x7F {
            return Err(DecodeError::invalid_field(CTX, "length", "reserved length octet 0xFF"));
        }
        let bytes = self.read_slice(count)?;
        let mut len: usize = 0;
        for &byte in bytes {
            if len > (usize::MAX >> 8) {
                return Err(DecodeError::unsupported(CTX, "length larger than the address space"));
            }
            len = (len << 8) | usize::from(byte);
        }
        Ok(len)
    }

    /// Reads any element, returning its identifier and a cursor over its contents.
    pub fn read_tlv(&mut self) -> DecodeResult<(Tag, ReadCursor<'a>)> {
        let tag = self.read_tag()?;
        let len = self.read_length()?;
        Ok((tag, self.split(len)?))
    }

    /// Reads an element that must have the identifier `expected`, returning a cursor over its contents.
    pub fn read_element(&mut self, expected: Tag) -> DecodeResult<ReadCursor<'a>> {
        let found = self.peek_tag()?;
        if found != expected {
            return Err(DecodeError::unexpected_tag(CTX, expected, found));
        }
        let (_, contents) = self.read_tlv()?;
        Ok(contents)
    }

    /// Reads an element with the identifier `tag` if it comes next; returns `None` otherwise.
    pub fn read_optional(&mut self, tag: Tag) -> DecodeResult<Option<ReadCursor<'a>>> {
        if self.next_is(tag) {
            self.read_element(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reads a `BOOLEAN` (or an implicitly tagged one).
    pub fn read_boolean(&mut self, tag: Tag) -> DecodeResult<bool> {
        let contents = self.read_element(tag)?;
        match contents.remaining() {
            [byte] => Ok(*byte != 0),
            other => Err(DecodeError::invalid_field(
                CTX,
                "BOOLEAN",
                format!("{} content bytes instead of 1", other.len()),
            )),
        }
    }

    /// Reads an `INTEGER` or `ENUMERATED` (or an implicitly tagged one) that fits an `i64`.
    pub fn read_integer(&mut self, tag: Tag) -> DecodeResult<i64> {
        let contents = self.read_element(tag)?;
        decode_integer(contents.remaining())
    }

    /// Reads an `INTEGER` or `ENUMERATED` that must fit `T`.
    pub fn read_integer_as<T: TryFrom<i64>>(&mut self, tag: Tag) -> DecodeResult<T> {
        let value = self.read_integer(tag)?;
        T::try_from(value).map_err(|_| {
            DecodeError::invalid_field(
                CTX,
                "INTEGER",
                format!("{value} is out of the range of {}", core::any::type_name::<T>()),
            )
        })
    }

    /// Reads an `OCTET STRING` (or an implicitly tagged one), returning its bytes.
    pub fn read_octet_string(&mut self, tag: Tag) -> DecodeResult<&'a [u8]> {
        Ok(self.read_element(tag)?.remaining())
    }

    /// Reads an `OCTET STRING` holding UTF-8 text, such as an `LDAPString`.
    pub fn read_utf8(&mut self, tag: Tag) -> DecodeResult<&'a str> {
        let bytes = self.read_octet_string(tag)?;
        core::str::from_utf8(bytes).map_err(|e| DecodeError::invalid_field(CTX, "LDAPString", e.to_string()))
    }

    /// Reads a `NULL` (or an implicitly tagged one).
    pub fn read_null(&mut self, tag: Tag) -> DecodeResult<()> {
        let contents = self.read_element(tag)?;
        if contents.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::invalid_field(CTX, "NULL", "non-empty contents"))
        }
    }
}

/// Decodes the contents of an `INTEGER` (two's complement, big-endian).
pub fn decode_integer(bytes: &[u8]) -> DecodeResult<i64> {
    let Some(&first) = bytes.first() else {
        return Err(DecodeError::invalid_field(CTX, "INTEGER", "empty contents"));
    };
    let sign: u8 = if first & 0x80 != 0 { 0xFF } else { 0x00 };
    // Tolerate redundant leading sign octets, as long as the value fits.
    let significant = bytes.iter().position(|&b| b != sign).unwrap_or(bytes.len());
    let start = if significant > 0 && bytes.get(significant).is_none_or(|b| (b & 0x80) != (sign & 0x80)) {
        significant - 1
    } else {
        significant
    };
    let digits = &bytes[start..];
    if digits.len() > 8 {
        return Err(DecodeError::unsupported(CTX, "INTEGER larger than 64 bits"));
    }
    let mut value: i64 = if sign == 0xFF { -1 } else { 0 };
    for &byte in digits {
        value = (value << 8) | i64::from(byte);
    }
    Ok(value)
}

/// Returns the minimal two's complement encoding of `value`.
fn integer_bytes(value: i64) -> ([u8; 8], usize) {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xFF && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    (bytes, start)
}

impl WriteBuf {
    /// Writes a BER identifier.
    pub fn write_tag(&mut self, tag: Tag) {
        let mut first = tag.class.bits();
        if tag.constructed {
            first |= 0x20;
        }
        if tag.number < 31 {
            // The number fits the five low bits.
            self.write_u8(first | (tag.number as u8));
            return;
        }
        self.write_u8(first | 0x1F);
        let groups = tag.encoded_len() - 1;
        for i in (0..groups).rev() {
            let group = ((tag.number >> (7 * i)) & 0x7F) as u8;
            self.write_u8(if i == 0 { group } else { group | 0x80 });
        }
    }

    /// Writes a definite-form length, in the minimal number of bytes.
    pub fn write_length(&mut self, len: usize) {
        if len < 0x80 {
            // Fits seven bits.
            self.write_u8(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            // At most `size_of::<usize>()` bytes follow.
            self.write_u8(0x80 | (bytes.len() - skip) as u8);
            self.write_slice(&bytes[skip..]);
        }
    }

    /// Writes a primitive element.
    pub fn write_primitive(&mut self, tag: Tag, contents: &[u8]) {
        self.write_tag(tag);
        self.write_length(contents.len());
        self.write_slice(contents);
    }

    /// Writes a `BOOLEAN` (or an implicitly tagged one).
    pub fn write_boolean(&mut self, tag: Tag, value: bool) {
        self.write_primitive(tag, &[if value { 0xFF } else { 0x00 }]);
    }

    /// Writes an `INTEGER` or `ENUMERATED` (or an implicitly tagged one).
    pub fn write_integer(&mut self, tag: Tag, value: i64) {
        let (bytes, start) = integer_bytes(value);
        self.write_primitive(tag, &bytes[start..]);
    }

    /// Writes an `OCTET STRING` (or an implicitly tagged one).
    pub fn write_octet_string(&mut self, tag: Tag, value: &[u8]) {
        self.write_primitive(tag, value);
    }

    /// Writes a `NULL` (or an implicitly tagged one).
    pub fn write_null(&mut self, tag: Tag) {
        self.write_primitive(tag, &[]);
    }

    /// Writes a constructed element whose contents `f` writes.
    ///
    /// The length is patched in once the contents are known; contents longer than 127 bytes shift them by
    /// the extra length bytes.
    pub fn write_constructed<F>(&mut self, tag: Tag, f: F) -> EncodeResult<()>
    where
        F: FnOnce(&mut WriteBuf) -> EncodeResult<()>,
    {
        self.write_tag(tag);
        let len_pos = self.inner.len();
        self.write_u8(0);
        f(self)?;
        let len = self.inner.len() - len_pos - 1;
        if len < 0x80 {
            // Fits seven bits.
            self.inner[len_pos] = len as u8;
        } else {
            let mut encoded = WriteBuf::with_capacity(9);
            encoded.write_length(len);
            self.inner[len_pos] = encoded.inner[0];
            let at = len_pos + 1;
            self.inner.splice(at..at, encoded.inner[1..].iter().copied());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// X.690 8.1.2.4: the high-tag form is for numbers from 31 on; `9F 03` is a second spelling of `[3]`.
    #[test]
    fn high_tag_form_only_for_high_numbers() {
        assert!(ReadCursor::new(&[0x9F, 0x03]).read_tag().is_err());
        assert!(ReadCursor::new(&[0xBF, 0x1E]).read_tag().is_err());
        assert_eq!(ReadCursor::new(&[0x9F, 0x1F]).read_tag().unwrap().number, 31);
    }

    fn encode(f: impl FnOnce(&mut WriteBuf)) -> Vec<u8> {
        let mut buf = WriteBuf::new();
        f(&mut buf);
        buf.into_inner()
    }

    #[test]
    fn tags() {
        for (tag, bytes) in [
            (Tag::SEQUENCE, &[0x30][..]),
            (Tag::application(0, true), &[0x60]),
            (Tag::application(10, false), &[0x4A]),
            (Tag::application(23, true), &[0x77]),
            (Tag::context(3, false), &[0x83]),
            (Tag::context(31, false), &[0x9F, 0x1F]),
            (Tag::context(201, true), &[0xBF, 0x81, 0x49]),
        ] {
            assert_eq!(encode(|b| b.write_tag(tag)), bytes, "{tag}");
            assert_eq!(tag.encoded_len(), bytes.len());
            let mut cursor = ReadCursor::new(bytes);
            assert_eq!(cursor.read_tag().unwrap(), tag);
            assert!(cursor.is_empty());
        }
        assert!(ReadCursor::new(&[0x9F, 0x80, 0x01]).read_tag().is_err());
        assert!(ReadCursor::new(&[0x9F, 0x81]).read_tag().unwrap_err().is_incomplete());
    }

    #[test]
    fn lengths() {
        for (len, bytes) in [
            (0usize, &[0x00][..]),
            (127, &[0x7F]),
            (128, &[0x81, 0x80]),
            (255, &[0x81, 0xFF]),
            (256, &[0x82, 0x01, 0x00]),
            (0x0123_4567, &[0x84, 0x01, 0x23, 0x45, 0x67]),
        ] {
            assert_eq!(encode(|b| b.write_length(len)), bytes);
            assert_eq!(length_len(len), bytes.len());
            assert_eq!(ReadCursor::new(bytes).read_length().unwrap(), len);
        }
        // Non-minimal long form, as Active Directory sends it.
        assert_eq!(ReadCursor::new(&[0x84, 0, 0, 0, 5]).read_length().unwrap(), 5);
        // Indefinite form.
        assert!(ReadCursor::new(&[0x80]).read_length().is_err());
        assert!(!ReadCursor::new(&[0x80]).read_length().unwrap_err().is_incomplete());
        assert!(
            ReadCursor::new(&[0x82, 0x01])
                .read_length()
                .unwrap_err()
                .is_incomplete()
        );
    }

    #[test]
    fn integers() {
        for (value, contents) in [
            (0i64, &[0x00][..]),
            (1, &[0x01]),
            (127, &[0x7F]),
            (128, &[0x00, 0x80]),
            (256, &[0x01, 0x00]),
            (-1, &[0xFF]),
            (-128, &[0x80]),
            (-129, &[0xFF, 0x7F]),
            (2_147_483_647, &[0x7F, 0xFF, 0xFF, 0xFF]),
            (i64::MAX, &[0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            (i64::MIN, &[0x80, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let bytes = encode(|b| b.write_integer(Tag::INTEGER, value));
            assert_eq!(&bytes[2..], contents, "{value}");
            assert_eq!(usize::from(bytes[1]), contents.len());
            assert_eq!(ReadCursor::new(&bytes).read_integer(Tag::INTEGER).unwrap(), value);
        }
        // Redundant leading octets are tolerated.
        assert_eq!(decode_integer(&[0x00, 0x00, 0x05]).unwrap(), 5);
        assert_eq!(decode_integer(&[0xFF, 0xFF, 0x80]).unwrap(), -128);
        assert_eq!(decode_integer(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]).unwrap(), 128);
        assert!(decode_integer(&[]).is_err());
        assert!(decode_integer(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let bytes = encode(|b| b.write_integer(Tag::ENUMERATED, 300));
        assert!(ReadCursor::new(&bytes).read_integer_as::<u8>(Tag::ENUMERATED).is_err());
        assert_eq!(
            ReadCursor::new(&bytes).read_integer_as::<u16>(Tag::ENUMERATED).unwrap(),
            300
        );
    }

    #[test]
    fn primitives() {
        let bytes = encode(|b| {
            b.write_boolean(Tag::BOOLEAN, true);
            b.write_boolean(Tag::context(4, false), false);
            b.write_octet_string(Tag::OCTET_STRING, b"cn");
            b.write_null(Tag::NULL);
        });
        assert_eq!(
            bytes,
            [0x01, 0x01, 0xFF, 0x84, 0x01, 0x00, 0x04, 0x02, b'c', b'n', 0x05, 0x00]
        );
        let mut cursor = ReadCursor::new(&bytes);
        assert!(cursor.read_boolean(Tag::BOOLEAN).unwrap());
        assert!(!cursor.read_boolean(Tag::context(4, false)).unwrap());
        assert_eq!(cursor.read_utf8(Tag::OCTET_STRING).unwrap(), "cn");
        cursor.read_null(Tag::NULL).unwrap();
        assert!(cursor.is_empty());

        // Any non-zero octet is true.
        assert!(ReadCursor::new(&[0x01, 0x01, 0x01]).read_boolean(Tag::BOOLEAN).unwrap());
        assert!(
            ReadCursor::new(&[0x01, 0x02, 0x01, 0x01])
                .read_boolean(Tag::BOOLEAN)
                .is_err()
        );
        assert!(ReadCursor::new(&[0x05, 0x01, 0x00]).read_null(Tag::NULL).is_err());
        assert!(
            ReadCursor::new(&[0x04, 0x01, 0xFF])
                .read_utf8(Tag::OCTET_STRING)
                .is_err()
        );
    }

    #[test]
    fn constructed() {
        let short = encode(|b| {
            b.write_constructed(Tag::SEQUENCE, |b| {
                b.write_integer(Tag::INTEGER, 5);
                Ok(())
            })
            .unwrap();
        });
        assert_eq!(short, [0x30, 0x03, 0x02, 0x01, 0x05]);

        let payload = [0xAB; 300];
        let long = encode(|b| {
            b.write_constructed(Tag::application(4, true), |b| {
                b.write_octet_string(Tag::OCTET_STRING, &payload);
                Ok(())
            })
            .unwrap();
        });
        assert_eq!(&long[..7], &[0x64, 0x82, 0x01, 0x30, 0x04, 0x82, 0x01]);
        assert_eq!(long.len(), 4 + 4 + 300);
        assert_eq!(frame_len(&long).unwrap(), long.len());

        let mut cursor = ReadCursor::new(&long);
        let mut contents = cursor.read_element(Tag::application(4, true)).unwrap();
        assert_eq!(contents.read_octet_string(Tag::OCTET_STRING).unwrap(), &payload);
        assert!(contents.is_empty() && cursor.is_empty());
    }

    #[test]
    fn element_errors() {
        let bytes = [0x30, 0x03, 0x02, 0x01, 0x05];
        let err = ReadCursor::new(&bytes).read_element(Tag::SET).unwrap_err();
        assert_eq!(
            err.kind,
            crate::DecodeErrorKind::UnexpectedTag {
                expected: Tag::SET,
                found: Tag::SEQUENCE
            }
        );
        assert!(
            ReadCursor::new(&bytes[..4])
                .read_element(Tag::SEQUENCE)
                .unwrap_err()
                .is_incomplete()
        );
        assert!(ReadCursor::new(&bytes).read_optional(Tag::SET).unwrap().is_none());
        assert!(ReadCursor::new(&[]).read_optional(Tag::SET).unwrap().is_none());
        assert!(frame_len(&bytes[..1]).unwrap_err().is_incomplete());
        assert_eq!(frame_len(&bytes[..2]).unwrap(), 5);
        assert_eq!(frame_len(&[0x30, 0x84, 0, 1, 0, 0]).unwrap(), 6 + 0x1_0000);
    }
}
