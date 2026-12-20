//! The composite SSH data types of [RFC 4251] section 5: `name-list` and `mpint`.
//!
//! [RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251#section-5

use core::fmt;

use crate::{DecodeError, DecodeResult, EncodeError, EncodeResult};

/// A `name-list`: comma-separated, non-empty US-ASCII names, such as algorithm names.
///
/// Construction does not validate the names; [`WriteBuf::write_name_list`](crate::WriteBuf::write_name_list)
/// does, and decoding does.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NameList(Vec<String>);

impl NameList {
    const CTX: &'static str = "NameList";

    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Parses the content of a `name-list` (the bytes after the `uint32` length).
    pub fn parse(bytes: &[u8]) -> DecodeResult<Self> {
        if bytes.is_empty() {
            return Ok(Self::new());
        }
        if !bytes.is_ascii() {
            return Err(DecodeError::invalid_field(Self::CTX, "name", "not US-ASCII"));
        }
        bytes
            .split(|&b| b == b',')
            .map(|name| {
                if name.is_empty() {
                    Err(DecodeError::invalid_field(Self::CTX, "name", "empty name"))
                } else {
                    // ASCII was checked above, so this is valid UTF-8.
                    Ok(String::from_utf8_lossy(name).into_owned())
                }
            })
            .collect::<DecodeResult<Vec<_>>>()
            .map(Self)
    }

    /// Checks that every name is non-empty US-ASCII without a comma.
    pub fn validate(&self) -> EncodeResult<()> {
        for name in &self.0 {
            if name.is_empty() {
                return Err(EncodeError::invalid_field(Self::CTX, "name", "empty name"));
            }
            if !name.is_ascii() || name.contains(',') {
                return Err(EncodeError::invalid_field(
                    Self::CTX,
                    "name",
                    format!("`{name}` is not US-ASCII without a comma"),
                ));
            }
        }
        Ok(())
    }

    pub fn names(&self) -> &[String] {
        &self.0
    }

    pub fn into_names(self) -> Vec<String> {
        self.0
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.iter().any(|n| n == name)
    }

    pub fn push(&mut self, name: impl Into<String>) {
        self.0.push(name.into());
    }

    /// The algorithm negotiation of [RFC 4253] section 7.1: the first name of `self` (the client's list)
    /// that `server` also lists.
    ///
    /// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7.1
    pub fn first_match<'a>(&'a self, server: &NameList) -> Option<&'a str> {
        self.iter().find(|name| server.contains(name))
    }
}

impl fmt::Display for NameList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, name) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            f.write_str(name)?;
        }
        Ok(())
    }
}

impl<S: Into<String>> FromIterator<S> for NameList {
    fn from_iter<I: IntoIterator<Item = S>>(iter: I) -> Self {
        Self(iter.into_iter().map(Into::into).collect())
    }
}

impl From<Vec<String>> for NameList {
    fn from(names: Vec<String>) -> Self {
        Self(names)
    }
}

impl From<&[&str]> for NameList {
    fn from(names: &[&str]) -> Self {
        names.iter().copied().collect()
    }
}

impl<const N: usize> From<[&str; N]> for NameList {
    fn from(names: [&str; N]) -> Self {
        names.into_iter().collect()
    }
}

/// An `mpint`: a two's complement, big-endian multiple precision integer.
///
/// The bytes are kept in their minimal form: zero is empty, and there is no redundant leading `0x00` or `0xff`
/// byte. This type does no arithmetic; the crypto crates convert it to and from their big integers.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Mpint(Vec<u8>);

impl Mpint {
    const CTX: &'static str = "Mpint";

    pub const ZERO: Self = Self(Vec::new());

    /// Builds a non-negative integer from unsigned big-endian bytes (leading zeros allowed).
    pub fn from_unsigned_be(bytes: &[u8]) -> Self {
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let magnitude = &bytes[start..];
        let mut out = Vec::with_capacity(magnitude.len() + 1);
        if magnitude.first().is_some_and(|&b| b & 0x80 != 0) {
            out.push(0);
        }
        out.extend_from_slice(magnitude);
        Self(out)
    }

    /// Builds an integer from two's complement big-endian bytes, dropping redundant sign bytes.
    pub fn from_twos_complement_be(bytes: &[u8]) -> Self {
        Self(bytes[minimal_start(bytes)..].to_vec())
    }

    pub fn from_i64(value: i64) -> Self {
        Self::from_twos_complement_be(&value.to_be_bytes())
    }

    /// Parses the content of an `mpint` (the bytes after the `uint32` length), rejecting redundant leading
    /// bytes as [RFC 4251] requires.
    ///
    /// [RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251#section-5
    pub fn parse(bytes: &[u8]) -> DecodeResult<Self> {
        if minimal_start(bytes) == 0 {
            Ok(Self(bytes.to_vec()))
        } else {
            Err(DecodeError::invalid_field(
                Self::CTX,
                "mpint",
                "unnecessary leading 0x00 or 0xff byte",
            ))
        }
    }

    /// The minimal two's complement big-endian bytes, as written on the wire.
    pub fn as_twos_complement(&self) -> &[u8] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_negative(&self) -> bool {
        self.0.first().is_some_and(|&b| b & 0x80 != 0)
    }

    /// The magnitude as unsigned big-endian bytes without leading zeros, or `None` when negative.
    pub fn unsigned_be(&self) -> Option<&[u8]> {
        match self.0.split_first() {
            None => Some(&[]),
            Some((&first, _)) if first & 0x80 != 0 => None,
            Some((0, rest)) => Some(rest),
            Some(_) => Some(&self.0),
        }
    }
}

/// Index of the first byte of the minimal two's complement form of `bytes`.
fn minimal_start(bytes: &[u8]) -> usize {
    let mut start = 0;
    while let [first, second, ..] = bytes[start..] {
        let redundant = (first == 0x00 && second & 0x80 == 0) || (first == 0xff && second & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    if bytes[start..] == [0] { bytes.len() } else { start }
}

impl fmt::Debug for Mpint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mpint(0x")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ReadCursor, WriteBuf};

    fn encode_mpint(value: &Mpint) -> Vec<u8> {
        let mut buf = WriteBuf::new();
        buf.write_mpint(value).unwrap();
        buf.into_inner()
    }

    /// The examples of RFC 4251 section 5.
    #[test]
    fn rfc4251_mpint_vectors() {
        let vectors: [(Mpint, &[u8]); 5] = [
            (Mpint::ZERO, &[0, 0, 0, 0]),
            (
                Mpint::from_unsigned_be(&[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]),
                &[0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7],
            ),
            (Mpint::from_unsigned_be(&[0x80]), &[0, 0, 0, 2, 0x00, 0x80]),
            (Mpint::from_i64(-0x1234), &[0, 0, 0, 2, 0xed, 0xcc]),
            (
                Mpint::from_i64(-0xdead_beef),
                &[0, 0, 0, 5, 0xff, 0x21, 0x52, 0x41, 0x11],
            ),
        ];
        for (value, wire) in vectors {
            assert_eq!(encode_mpint(&value), wire, "{value:?}");
            assert_eq!(ReadCursor::new(wire).read_mpint().unwrap(), value);
        }
    }

    #[test]
    fn mpint_normalization() {
        assert_eq!(Mpint::from_unsigned_be(&[0, 0, 0]), Mpint::ZERO);
        assert_eq!(Mpint::from_unsigned_be(&[0, 0, 0x7f]).as_twos_complement(), [0x7f]);
        assert_eq!(
            Mpint::from_twos_complement_be(&[0xff, 0xff, 0x80]).as_twos_complement(),
            [0x80]
        );
        assert_eq!(
            Mpint::from_twos_complement_be(&[0xff, 0x7f]).as_twos_complement(),
            [0xff, 0x7f]
        );
        assert_eq!(Mpint::from_twos_complement_be(&[0xff]).as_twos_complement(), [0xff]);
        assert_eq!(Mpint::from_i64(0), Mpint::ZERO);
        assert_eq!(Mpint::from_i64(-1).as_twos_complement(), [0xff]);
    }

    #[test]
    fn mpint_rejects_redundant_bytes() {
        assert!(Mpint::parse(&[0x00]).is_err());
        assert!(Mpint::parse(&[0x00, 0x7f]).is_err());
        assert!(Mpint::parse(&[0xff, 0x80]).is_err());
        assert!(Mpint::parse(&[0x00, 0x80]).is_ok());
        assert!(Mpint::parse(&[0xff, 0x7f]).is_ok());
    }

    #[test]
    fn mpint_sign_and_magnitude() {
        let positive = Mpint::from_unsigned_be(&[0x80, 0x01]);
        assert!(!positive.is_negative());
        assert_eq!(positive.unsigned_be(), Some(&[0x80, 0x01][..]));
        assert_eq!(Mpint::from_unsigned_be(&[0x12]).unsigned_be(), Some(&[0x12][..]));
        assert_eq!(Mpint::ZERO.unsigned_be(), Some(&[][..]));
        assert!(Mpint::from_i64(-5).is_negative());
        assert_eq!(Mpint::from_i64(-5).unsigned_be(), None);
    }

    /// The examples of RFC 4251 section 5.
    #[test]
    fn rfc4251_name_list_vectors() {
        let vectors: [(NameList, &[u8]); 3] = [
            (NameList::new(), b"\x00\x00\x00\x00"),
            (NameList::from(["zlib"]), b"\x00\x00\x00\x04zlib"),
            (NameList::from(["zlib", "none"]), b"\x00\x00\x00\x09zlib,none"),
        ];
        for (list, wire) in vectors {
            let mut buf = WriteBuf::new();
            buf.write_name_list(&list).unwrap();
            assert_eq!(buf.as_slice(), wire);
            assert_eq!(ReadCursor::new(wire).read_name_list().unwrap(), list);
        }
    }

    #[test]
    fn name_list_validation() {
        assert!(NameList::parse(b"a,,b").is_err());
        assert!(NameList::parse(b"a,").is_err());
        assert!(NameList::parse(b",a").is_err());
        assert!(NameList::parse("é".as_bytes()).is_err());
        let mut buf = WriteBuf::new();
        assert!(buf.write_name_list(&NameList::from(["a,b"])).is_err());
        assert!(buf.write_name_list(&NameList::from([""])).is_err());
        assert!(buf.write_name_list(&NameList::from(["ü"])).is_err());
    }

    #[test]
    fn negotiation() {
        let client = NameList::from(["curve25519-sha256", "ecdh-sha2-nistp256"]);
        let server = NameList::from(["ecdh-sha2-nistp256", "curve25519-sha256"]);
        assert_eq!(client.first_match(&server), Some("curve25519-sha256"));
        assert_eq!(client.first_match(&NameList::from(["none"])), None);
        assert_eq!(client.to_string(), "curve25519-sha256,ecdh-sha2-nistp256");
    }
}
