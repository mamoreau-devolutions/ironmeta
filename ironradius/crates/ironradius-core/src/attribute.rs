use core::fmt;
use std::net::IpAddr;

use crate::{AttributeKind, Error, Result};

/// The enterprise number of Microsoft, for [`VendorAttribute`].
pub const VENDOR_MICROSOFT: u32 = 311;

/// The longest value of an attribute.
pub(crate) const MAX_VALUE_LEN: usize = 253;

/// An attribute of a packet: a kind, and up to 253 bytes whose meaning depends on it.
#[derive(Clone, PartialEq, Eq)]
pub struct Attribute {
    kind: AttributeKind,
    value: Vec<u8>,
}

impl Attribute {
    pub fn new(kind: AttributeKind, value: impl Into<Vec<u8>>) -> Result<Self> {
        let value = value.into();
        if value.len() > MAX_VALUE_LEN {
            return Err(Error::TooLong {
                what: kind.name().unwrap_or("attribute"),
                len: value.len(),
                max: MAX_VALUE_LEN,
            });
        }
        Ok(Self { kind, value })
    }

    /// A number, or one of a list, such as [`AttributeKind::NAS_PORT`].
    pub fn u32(kind: AttributeKind, value: u32) -> Self {
        Self {
            kind,
            value: value.to_be_bytes().to_vec(),
        }
    }

    /// `NAS-IP-Address`, or `NAS-IPv6-Address`.
    pub fn nas_ip(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => Self {
                kind: AttributeKind::NAS_IP_ADDRESS,
                value: address.octets().to_vec(),
            },
            IpAddr::V6(address) => Self {
                kind: AttributeKind::NAS_IPV6_ADDRESS,
                value: address.octets().to_vec(),
            },
        }
    }

    /// One attribute of a vendor, in a `Vendor-Specific` of its own.
    pub fn vendor(vendor: u32, kind: u8, value: &[u8]) -> Result<Self> {
        let too_long = || Error::TooLong {
            what: "vendor attribute",
            len: value.len(),
            max: MAX_VALUE_LEN - 6,
        };
        if value.len() > MAX_VALUE_LEN - 6 {
            return Err(too_long());
        }
        let mut bytes = vendor.to_be_bytes().to_vec();
        bytes.push(kind);
        bytes.push(u8::try_from(value.len() + 2).map_err(|_| too_long())?);
        bytes.extend(value);
        Self::new(AttributeKind::VENDOR_SPECIFIC, bytes)
    }

    pub fn kind(&self) -> AttributeKind {
        self.kind
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// The attributes in a `Vendor-Specific`, when it has the usual form: a kind, a length and a value for each. `None` for
    /// other attributes, and for vendors with a form of their own.
    pub fn vendor_attributes(&self) -> Option<Vec<VendorAttribute<'_>>> {
        if self.kind != AttributeKind::VENDOR_SPECIFIC {
            return None;
        }
        let (vendor, mut rest) = self.value.split_first_chunk()?;
        let vendor = u32::from_be_bytes(*vendor);
        let mut attributes = Vec::new();
        while let [kind, len, ..] = *rest {
            let value = rest.get(2..usize::from(len))?;
            attributes.push(VendorAttribute { vendor, kind, value });
            rest = &rest[usize::from(len)..];
        }
        (rest.is_empty() && !attributes.is_empty()).then_some(attributes)
    }
}

/// The value of a kind that keeps a secret is left out.
impl fmt::Debug for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}=", self.kind)?;
        if self.kind == AttributeKind::USER_PASSWORD {
            return f.write_str("***");
        }
        match core::str::from_utf8(&self.value) {
            Ok(text) if self.kind.is_text() => write!(f, "{text:?}"),
            _ => {
                f.write_str("0x")?;
                self.value.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }
    }
}

/// An attribute inside of a `Vendor-Specific`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorAttribute<'a> {
    pub vendor: u32,
    pub kind: u8,
    pub value: &'a [u8],
}

/// The text of all attributes of this kind, one after the other: a long `Reply-Message` comes in several. Bytes that are not
/// UTF-8 are replaced.
pub fn text(attributes: &[Attribute], kind: AttributeKind) -> Option<String> {
    let values: Vec<_> = attributes.iter().filter(|a| a.kind == kind).collect();
    if values.is_empty() {
        return None;
    }
    let bytes: Vec<u8> = values.iter().flat_map(|a| a.value.iter().copied()).collect();
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The number in the first attribute of this kind, when it has four bytes.
pub fn u32_value(attributes: &[Attribute], kind: AttributeKind) -> Option<u32> {
    let attribute = attributes.iter().find(|a| a.kind == kind)?;
    Some(u32::from_be_bytes(attribute.value.as_slice().try_into().ok()?))
}

/// The address in the first attribute of this kind, when it has four or sixteen bytes.
pub fn ip_address(attributes: &[Attribute], kind: AttributeKind) -> Option<IpAddr> {
    let value = attributes.iter().find(|a| a.kind == kind)?.value.as_slice();
    if let Ok(address) = <[u8; 4]>::try_from(value) {
        return Some(address.into());
    }
    <[u8; 16]>::try_from(value).ok().map(IpAddr::from)
}

pub(crate) fn find(attributes: &[Attribute], kind: AttributeKind) -> Option<&[u8]> {
    attributes.iter().find(|a| a.kind == kind).map(Attribute::value)
}

/// The first attribute of Microsoft's of this kind.
pub(crate) fn find_microsoft(attributes: &[Attribute], kind: u8) -> Option<&[u8]> {
    attributes
        .iter()
        .filter_map(Attribute::vendor_attributes)
        .flatten()
        .find(|a| a.vendor == VENDOR_MICROSOFT && a.kind == kind)
        .map(|a| a.value)
}
