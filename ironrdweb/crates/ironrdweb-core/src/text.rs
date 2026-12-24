//! The text of a file, in UTF-8 or, with a byte order mark, in UTF-16.

use std::borrow::Cow;

use crate::{Encoding, Error, Result};

pub(crate) fn decode<'a>(what: &'static str, bytes: &'a [u8]) -> Result<(Encoding, Cow<'a, str>)> {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let (units, rest) = bytes.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(Error::malformed(what, "half a character of UTF-16"));
        }
        String::from_utf16(&units.iter().map(|b| unit(*b)).collect::<Vec<_>>())
            .map_err(|_| Error::malformed(what, "not UTF-16"))
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Ok((Encoding::Utf16, utf16(rest, u16::from_le_bytes)?.into()));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Ok((Encoding::Utf16, utf16(rest, u16::from_be_bytes)?.into()));
    }
    let (encoding, rest) = match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        Some(rest) => (Encoding::Utf8WithMark, rest),
        None => (Encoding::Utf8, bytes),
    };
    let text = core::str::from_utf8(rest).map_err(|_| Error::malformed(what, "neither UTF-8 nor UTF-16"))?;
    Ok((encoding, text.into()))
}
