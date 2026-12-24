use crate::{Error, MAX_FILE, Result};

/// How the characters of a text file are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// Bytes in the code page of the computer that wrote the file, which the file does not say. The bytes above 127 are
    /// read as the characters U+0080 to U+00FF: they may show wrong, but are written back as they were. Only ASCII can be
    /// written anew.
    Ansi,
    /// With a byte order mark.
    Utf8,
    /// With a byte order mark: what the security template and the lists of scripts have.
    Utf16,
}

const UTF8_MARK: &[u8] = b"\xEF\xBB\xBF";
const UTF16_MARK: &[u8] = b"\xFF\xFE";

/// Reads a whole file. Text that could not be written back as it was is an error.
pub(crate) fn decode(what: &'static str, bytes: &[u8]) -> Result<(Encoding, String)> {
    if bytes.len() > MAX_FILE {
        return Err(Error::malformed(what, format!("{} bytes", bytes.len())));
    }
    if let Some(bytes) = bytes.strip_prefix(UTF16_MARK) {
        Ok((Encoding::Utf16, utf16(what, bytes)?))
    } else if let Some(bytes) = bytes.strip_prefix(UTF8_MARK) {
        let text = std::str::from_utf8(bytes).map_err(|e| Error::malformed(what, e.to_string()))?;
        Ok((Encoding::Utf8, text.to_owned()))
    } else {
        Ok((Encoding::Ansi, bytes.iter().copied().map(char::from).collect()))
    }
}

/// The text of UTF-16LE bytes, all of them.
pub(crate) fn utf16(what: &'static str, bytes: &[u8]) -> Result<String> {
    let (units, []) = bytes.as_chunks::<2>() else {
        return Err(Error::malformed(what, "half a character of UTF-16"));
    };
    char::decode_utf16(units.iter().map(|unit| u16::from_le_bytes(*unit)))
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| Error::malformed(what, e.to_string()))
}

/// The bytes of UTF-16LE.
pub(crate) fn to_utf16(text: &str) -> impl Iterator<Item = u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes)
}

impl Encoding {
    /// The mark at the start of the file.
    pub(crate) const fn mark(self) -> &'static [u8] {
        match self {
            Self::Ansi => b"",
            Self::Utf8 => UTF8_MARK,
            Self::Utf16 => UTF16_MARK,
        }
    }

    pub(crate) fn write(self, text: &str, out: &mut Vec<u8>) {
        match self {
            // The characters come from `decode`, or are ASCII.
            Self::Ansi => out.extend(text.chars().map(|c| u8::try_from(c).unwrap_or(b'?'))),
            Self::Utf8 => out.extend_from_slice(text.as_bytes()),
            Self::Utf16 => out.extend(to_utf16(text)),
        }
    }
}

/// Text to show, when it is some.
pub(crate) fn text_of(value: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(value).ok()?;
    (!text.chars().any(char::is_control)).then_some(text)
}
