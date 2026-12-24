use core::fmt;

use crate::{Attribute, AttributeKind, Error, Result};

/// The code, the identifier, the length and the authenticator.
pub const HEADER_LEN: usize = 20;

/// The longest packet ([RFC 2865] section 3).
///
/// [RFC 2865]: https://www.rfc-editor.org/rfc/rfc2865
pub const MAX_PACKET_LEN: usize = 4096;

/// The kind of a packet.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(pub u8);

impl Code {
    pub const ACCESS_REQUEST: Self = Self(1);
    pub const ACCESS_ACCEPT: Self = Self(2);
    pub const ACCESS_REJECT: Self = Self(3);
    pub const ACCOUNTING_REQUEST: Self = Self(4);
    pub const ACCOUNTING_RESPONSE: Self = Self(5);
    pub const ACCESS_CHALLENGE: Self = Self(11);
    pub const STATUS_SERVER: Self = Self(12);

    pub(crate) fn is_access_answer(self) -> bool {
        matches!(self, Self::ACCESS_ACCEPT | Self::ACCESS_REJECT | Self::ACCESS_CHALLENGE)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ACCESS_REQUEST => f.write_str("Access-Request"),
            Self::ACCESS_ACCEPT => f.write_str("Access-Accept"),
            Self::ACCESS_REJECT => f.write_str("Access-Reject"),
            Self::ACCOUNTING_REQUEST => f.write_str("Accounting-Request"),
            Self::ACCOUNTING_RESPONSE => f.write_str("Accounting-Response"),
            Self::ACCESS_CHALLENGE => f.write_str("Access-Challenge"),
            Self::STATUS_SERVER => f.write_str("Status-Server"),
            Self(code) => write!(f, "packet of code {code}"),
        }
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The bytes of a packet, taken apart and not checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub code: Code,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub attributes: Vec<Attribute>,
}

/// The length of the packet that starts with `start`, once enough of it is there: TCP and TLS carry packets one after the
/// other.
pub fn packet_len(start: &[u8]) -> Result<Option<usize>> {
    let Some(&[high, low]) = start.get(2..4) else {
        return Ok(None);
    };
    let len = usize::from(u16::from_be_bytes([high, low]));
    if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&len) {
        return Err(Error::malformed("packet", format!("a length of {len}")));
    }
    Ok(Some(len))
}

impl Packet {
    /// Bytes after the packet are padding, and ignored.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let truncated = || Error::malformed("packet", format!("cut off at {} bytes", bytes.len()));
        let len = packet_len(bytes)?.ok_or_else(truncated)?;
        let bytes = bytes.get(..len).ok_or_else(truncated)?;
        let (header, mut rest) = bytes.split_first_chunk::<HEADER_LEN>().ok_or_else(truncated)?;
        let mut authenticator = [0; 16];
        authenticator.copy_from_slice(&header[4..]);
        let mut attributes = Vec::new();
        while let [kind, len, ..] = *rest {
            let len = usize::from(len);
            let value = rest.get(2..len).ok_or_else(|| {
                Error::malformed(
                    "attribute",
                    format!(
                        "{} has a length of {len}, and {} bytes are left",
                        AttributeKind(kind),
                        rest.len()
                    ),
                )
            })?;
            attributes.push(Attribute::new(AttributeKind(kind), value)?);
            rest = &rest[len..];
        }
        if !rest.is_empty() {
            return Err(Error::malformed("packet", "a byte after the attributes"));
        }
        Ok(Self {
            code: Code(header[0]),
            identifier: header[1],
            authenticator,
            attributes,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let len = HEADER_LEN + self.attributes.iter().map(|a| a.value().len() + 2).sum::<usize>();
        let too_long = || Error::TooLong {
            what: "packet",
            len,
            max: MAX_PACKET_LEN,
        };
        if len > MAX_PACKET_LEN {
            return Err(too_long());
        }
        let mut bytes = Vec::with_capacity(len);
        bytes.extend([self.code.0, self.identifier]);
        bytes.extend(u16::try_from(len).map_err(|_| too_long())?.to_be_bytes());
        bytes.extend(self.authenticator);
        for attribute in &self.attributes {
            bytes.push(attribute.kind().0);
            bytes.push(u8::try_from(attribute.value().len() + 2).map_err(|_| too_long())?);
            bytes.extend(attribute.value());
        }
        Ok(bytes)
    }
}
