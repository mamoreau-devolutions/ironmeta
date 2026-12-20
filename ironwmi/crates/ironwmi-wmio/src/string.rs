//! Encoded-String ([MS-WMIO] 2.2.78) and the string dictionary ([MS-WMIO] 2.2.80).

use ironwmi_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

const CTX: &str = "Encoded-String";

/// `Encoded-String-Flag` of a string compressed to one octet per character (U+0000 to U+00FF).
pub const FLAG_COMPRESSED: u8 = 0x00;
/// `Encoded-String-Flag` of a UTF-16LE string.
pub const FLAG_UTF16: u8 = 0x01;

/// The strings a `DictionaryReference` can name, by ordinal ([MS-WMIO] 2.2.80).
pub const DICTIONARY: [&str; 11] = [
    "\"", "key", "", "read", "write", "volatile", "provider", "dynamic", "cimwin32", "DWORD", "CIMTYPE",
];

/// Returns the ordinal of `s` in the string dictionary.
pub fn dictionary_index(s: &str) -> Option<u32> {
    DICTIONARY.iter().position(|entry| *entry == s).map(|i| i as u32)
}

/// Size, in octets, of the Encoded-String of `s`, flag and terminator included.
pub fn encoded_len(s: &str) -> usize {
    if is_compressible(s) {
        1 + s.chars().count() + 1
    } else {
        1 + s.encode_utf16().count() * 2 + 2
    }
}

fn is_compressible(s: &str) -> bool {
    s.chars().all(|c| u32::from(c) <= 0xFF)
}

/// Writes the Encoded-String of `s`: compressed when every character is in U+0000 to U+00FF, UTF-16
/// otherwise.
///
/// A string that contains U+0000 is cut at that character by decoders.
pub fn write_encoded_string(dst: &mut WriteBuf, s: &str) {
    if is_compressible(s) {
        dst.write_u8(FLAG_COMPRESSED);
        for c in s.chars() {
            dst.write_u8(u32::from(c) as u8);
        }
        dst.write_u8(0);
    } else {
        dst.write_u8(FLAG_UTF16);
        for unit in s.encode_utf16() {
            dst.write_u16(unit);
        }
        dst.write_u16(0);
    }
}

/// Reads an Encoded-String.
pub fn read_encoded_string(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    match src.read_u8()? {
        FLAG_COMPRESSED => {
            let rest = src.remaining();
            let end = rest
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| DecodeError::not_enough_bytes(CTX, rest.len(), rest.len() + 1))?;
            let s = rest[..end].iter().map(|b| char::from(*b)).collect();
            src.advance(end + 1)?;
            Ok(s)
        }
        FLAG_UTF16 => {
            let mut units = Vec::new();
            loop {
                match src.read_u16()? {
                    0 => break,
                    unit => units.push(unit),
                }
            }
            Ok(char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect())
        }
        flag => Err(DecodeError::invalid_field(
            CTX,
            "Encoded-String-Flag",
            format!("unknown flag {flag:#04x}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(s: &str, expected: &[u8]) {
        let mut buf = WriteBuf::new();
        write_encoded_string(&mut buf, s);
        assert_eq!(buf.as_slice(), expected);
        assert_eq!(encoded_len(s), expected.len());
        let mut cursor = ReadCursor::new(expected);
        assert_eq!(read_encoded_string(&mut cursor).unwrap(), s);
        assert!(cursor.is_empty());
    }

    #[test]
    fn compressed_strings() {
        // [MS-WMIO] 3: the class name "Base".
        roundtrip("Base", &[0x00, 0x42, 0x61, 0x73, 0x65, 0x00]);
        roundtrip("", &[0x00, 0x00]);
        roundtrip("é", &[0x00, 0xE9, 0x00]);
    }

    #[test]
    fn utf16_strings() {
        roundtrip("€1", &[0x01, 0xAC, 0x20, 0x31, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn malformed_strings() {
        assert!(
            read_encoded_string(&mut ReadCursor::new(&[0x00, 0x41]))
                .unwrap_err()
                .is_incomplete()
        );
        assert!(read_encoded_string(&mut ReadCursor::new(&[0x01, 0x41, 0x00])).is_err());
        assert!(read_encoded_string(&mut ReadCursor::new(&[0x02, 0x00])).is_err());
    }

    #[test]
    fn dictionary() {
        assert_eq!(dictionary_index("CIMTYPE"), Some(10));
        assert_eq!(dictionary_index("key"), Some(1));
        assert_eq!(dictionary_index("Key"), None);
    }
}
