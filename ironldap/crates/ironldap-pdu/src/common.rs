//! Helpers shared by the message modules.

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, Tag, WriteBuf};

/// `maxInt` of [RFC 4511] section 4.1.1: the upper bound of message IDs, limits and counts.
///
/// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.1.1
pub const MAX_INT: u32 = 2_147_483_647;

/// Reads an `OCTET STRING` holding UTF-8 text into an owned string.
pub(crate) fn read_string(src: &mut ReadCursor<'_>, tag: Tag) -> DecodeResult<String> {
    src.read_utf8(tag).map(str::to_owned)
}

/// Reads an `OCTET STRING` into an owned vector.
pub(crate) fn read_bytes(src: &mut ReadCursor<'_>, tag: Tag) -> DecodeResult<Vec<u8>> {
    src.read_octet_string(tag).map(<[u8]>::to_vec)
}

/// Reads every remaining element of a `SEQUENCE OF LDAPString`.
pub(crate) fn read_strings(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<String>> {
    let mut out = Vec::new();
    while !src.is_empty() {
        out.push(read_string(src, Tag::OCTET_STRING)?);
    }
    Ok(out)
}

/// Writes each string as an `OCTET STRING`.
pub(crate) fn write_strings(dst: &mut WriteBuf, strings: &[String]) {
    for s in strings {
        dst.write_octet_string(Tag::OCTET_STRING, s.as_bytes());
    }
}

/// Reads an `INTEGER (0 .. maxInt)`.
pub(crate) fn read_max_int(src: &mut ReadCursor<'_>, context: &'static str, field: &'static str) -> DecodeResult<u32> {
    let value = src.read_integer(Tag::INTEGER)?;
    u32::try_from(value)
        .ok()
        .filter(|v| *v <= MAX_INT)
        .ok_or_else(|| DecodeError::invalid_field(context, field, format!("{value} is outside 0..maxInt")))
}

/// Writes an `INTEGER (0 .. maxInt)`.
pub(crate) fn write_max_int(
    dst: &mut WriteBuf,
    context: &'static str,
    field: &'static str,
    value: u32,
) -> EncodeResult<()> {
    if value > MAX_INT {
        return Err(EncodeError::invalid_field(
            context,
            field,
            format!("{value} exceeds maxInt"),
        ));
    }
    dst.write_integer(Tag::INTEGER, i64::from(value));
    Ok(())
}

/// Reads an `ENUMERATED` and maps it with `from`, failing on values it does not know.
pub(crate) fn read_enum<T>(
    src: &mut ReadCursor<'_>,
    context: &'static str,
    field: &'static str,
    from: impl FnOnce(i64) -> Option<T>,
) -> DecodeResult<T> {
    let value = src.read_integer(Tag::ENUMERATED)?;
    from(value).ok_or_else(|| DecodeError::invalid_field(context, field, format!("unknown value {value}")))
}

/// Decodes `f` over the contents of an element already known to be complete: running out of bytes inside
/// it is a malformed length, not a reason to wait for more input.
pub(crate) fn complete<'a, T>(
    contents: ReadCursor<'a>,
    f: impl FnOnce(&mut ReadCursor<'a>) -> DecodeResult<T>,
) -> DecodeResult<T> {
    let mut contents = contents;
    f(&mut contents).map_err(DecodeError::into_truncated)
}

/// Parses a decimal number of digits only: `str::parse` also takes a `+` before them.
pub(crate) fn parse_decimal<T: core::str::FromStr>(text: &str) -> Option<T> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}
