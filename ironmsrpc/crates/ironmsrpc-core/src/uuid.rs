//! UUIDs (also called GUIDs), as \[C706\] appendix A and [MS-DTYP] 2.3.4 define them.

use core::fmt;
use core::str::FromStr;

use crate::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

/// A UUID, kept as its four fields so that it encodes in any data representation.
///
/// On the wire (little-endian data representation, which is what MS-RPC uses) the first three fields are
/// little-endian and the last eight bytes are in order: `01234567-89AB-CDEF-0123-456789ABCDEF` encodes as
/// `67 45 23 01 AB 89 EF CD 01 23 45 67 89 AB CD EF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Uuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Uuid {
    /// The nil UUID, `00000000-0000-0000-0000-000000000000`.
    pub const NIL: Self = Self::new(0, 0, 0, [0; 8]);

    /// Size of a UUID on the wire.
    pub const SIZE: usize = 16;

    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }

    pub const fn is_nil(&self) -> bool {
        self.data1 == 0 && self.data2 == 0 && self.data3 == 0 && u64::from_le_bytes(self.data4) == 0
    }

    /// The little-endian wire representation.
    pub const fn to_le_bytes(&self) -> [u8; 16] {
        let a = self.data1.to_le_bytes();
        let b = self.data2.to_le_bytes();
        let c = self.data3.to_le_bytes();
        let d = self.data4;
        [
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }

    /// Parses the little-endian wire representation.
    pub const fn from_le_bytes(b: [u8; 16]) -> Self {
        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    /// Writes the little-endian wire representation.
    pub fn write(&self, dst: &mut WriteBuf) {
        dst.write_slice(&self.to_le_bytes());
    }

    /// Reads the little-endian wire representation.
    pub fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self::from_le_bytes(src.read_array()?))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = &self.data4;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1, self.data2, self.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }
}

impl FromStr for Uuid {
    type Err = DecodeError;

    /// Parses the text form, `01234567-89ab-cdef-0123-456789abcdef`, optionally in braces.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const CTX: &str = "Uuid";
        let s = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(s);
        let invalid = || DecodeError::invalid_field(CTX, "text", format!("`{s}` is not a UUID"));
        let groups: Vec<&str> = s.split('-').collect();
        let lengths = [8, 4, 4, 4, 12];
        if groups.len() != lengths.len()
            || groups
                .iter()
                .zip(lengths)
                .any(|(g, len)| g.len() != len || !g.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(invalid());
        }
        let hex = |g: &str| u64::from_str_radix(g, 16).map_err(|_| invalid());
        let clock = hex(groups[3])?.to_be_bytes();
        let node = hex(groups[4])?.to_be_bytes();
        Ok(Self {
            data1: u32::try_from(hex(groups[0])?).map_err(|_| invalid())?,
            data2: u16::try_from(hex(groups[1])?).map_err(|_| invalid())?,
            data3: u16::try_from(hex(groups[2])?).map_err(|_| invalid())?,
            data4: [clock[6], clock[7], node[2], node[3], node[4], node[5], node[6], node[7]],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NDR: Uuid = Uuid::new(
        0x8A88_5D04,
        0x1CEB,
        0x11C9,
        [0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60],
    );

    #[test]
    fn text_round_trip() {
        assert_eq!(NDR.to_string(), "8a885d04-1ceb-11c9-9fe8-08002b104860");
        assert_eq!("8A885D04-1CEB-11C9-9FE8-08002B104860".parse::<Uuid>().unwrap(), NDR);
        assert_eq!("{8a885d04-1ceb-11c9-9fe8-08002b104860}".parse::<Uuid>().unwrap(), NDR);
        assert!("8a885d04-1ceb-11c9-9fe8-08002b10486".parse::<Uuid>().is_err());
        assert!("8a885d04-1ceb-11c9-9fe8-08002b10486g".parse::<Uuid>().is_err());
        assert!("8a885d041ceb-11c9-9fe8-08002b104860".parse::<Uuid>().is_err());
        assert!("+a885d04-1ceb-11c9-9fe8-08002b104860".parse::<Uuid>().is_err());
    }

    #[test]
    fn wire_order() {
        let bytes = NDR.to_le_bytes();
        assert_eq!(
            bytes,
            [
                0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60
            ]
        );
        assert_eq!(Uuid::from_le_bytes(bytes), NDR);
        let mut buf = WriteBuf::new();
        NDR.write(&mut buf);
        assert_eq!(Uuid::read(&mut ReadCursor::new(buf.as_slice())).unwrap(), NDR);
        assert!(Uuid::NIL.is_nil());
        assert!(!NDR.is_nil());
    }
}
