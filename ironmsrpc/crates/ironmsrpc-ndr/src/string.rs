//! Strings (\[C706\] 14.3.4, [MS-RPCE] 2.2.5.3.3) and `RPC_UNICODE_STRING` ([MS-DTYP] 2.3.10).

use ironmsrpc_core::{from_utf16le, len_u16, utf16le};

use crate::{DecodeResult, EncodeResult, NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType};

/// Writes the maximum count, offset and actual count of a terminated string of `len` characters.
fn encode_string_counts(len: usize, e: &mut NdrEncoder) -> EncodeResult<()> {
    e.write_count(0)?;
    e.write_count(len + 1)
}

/// Reads the offset and actual count of a string, after its maximum count (hoisted or not).
fn decode_string_counts(context: &'static str, d: &mut NdrDecoder<'_>) -> DecodeResult<usize> {
    let max_count = d.pop_conformance()?;
    let offset = d.read_count()?;
    let len = d.read_count()?;
    if offset.checked_add(len).is_none_or(|end| end > max_count) {
        return Err(crate::DecodeError::invalid_field(
            context,
            "actual count",
            format!("offset {offset} + {len} characters exceed the maximum count {max_count}"),
        ));
    }
    d.check_count(len)?;
    Ok(len)
}

/// Cuts a decoded string at its terminator.
fn until_nul<T: PartialEq + Default>(chars: &[T]) -> &[T] {
    let end = chars.iter().position(|c| *c == T::default()).unwrap_or(chars.len());
    &chars[..end]
}

/// A conformant varying, null-terminated string of `wchar_t` (`[string] wchar_t*`, `[string] wchar_t s[]`).
///
/// The terminator is added when encoding and removed when decoding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct WideString(pub String);

impl From<&str> for WideString {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for WideString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl NdrType for WideString {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for WideString {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.0.encode_utf16().count() + 1)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_string_counts(self.0.encode_utf16().count(), e)?;
        e.write_bytes(&utf16le(&self.0));
        e.write_bytes(&[0, 0]);
        Ok(())
    }
}

impl NdrDecode for WideString {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let max_count = d.read_count()?;
        d.push_conformance(max_count);
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let len = decode_string_counts("WideString", d)?;
        let bytes = d.read_bytes(len * 2)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Ok(Self(
            char::decode_utf16(until_nul(&units).iter().copied())
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        ))
    }
}

/// A conformant varying, null-terminated string of `char` (`[string] char*`).
///
/// The characters are taken as UTF-8 (ASCII in practice); invalid sequences decode to U+FFFD.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct AnsiString(pub String);

impl From<&str> for AnsiString {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl NdrType for AnsiString {
    const CONFORMANT: bool = true;

    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for AnsiString {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        e.write_count(self.0.len() + 1)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        encode_string_counts(self.0.len(), e)?;
        e.write_bytes(self.0.as_bytes());
        e.write_u8(0);
        Ok(())
    }
}

impl NdrDecode for AnsiString {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        let max_count = d.read_count()?;
        d.push_conformance(max_count);
        Ok(())
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let len = decode_string_counts("AnsiString", d)?;
        let bytes = d.read_bytes(len)?;
        Ok(Self(String::from_utf8_lossy(until_nul(bytes)).into_owned()))
    }
}

/// `RPC_UNICODE_STRING` ([MS-DTYP] 2.3.10): a counted UTF-16 string without terminator.
///
/// ```text
/// typedef struct _RPC_UNICODE_STRING {
///     unsigned short Length;
///     unsigned short MaximumLength;
///     [size_is(MaximumLength/2), length_is(Length/2)] WCHAR* Buffer;
/// } RPC_UNICODE_STRING;
/// ```
///
/// `None` is a null `Buffer`. `MaximumLength` is encoded equal to `Length`. Decoding holds the buffer's counts to
/// the lengths, as Windows does: its maximum count is `MaximumLength / 2`, its actual count `Length / 2`, and
/// `Length` is at most `MaximumLength`; a filtering proxy otherwise decodes another string than the server.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct RpcUnicodeString(pub Option<String>);

impl RpcUnicodeString {
    const CTX: &'static str = "RpcUnicodeString";
}

impl From<&str> for RpcUnicodeString {
    fn from(s: &str) -> Self {
        Self(Some(s.to_owned()))
    }
}

impl NdrType for RpcUnicodeString {
    fn alignment(syntax: NdrSyntax) -> usize {
        syntax.pointer_size()
    }
}

impl NdrEncode for RpcUnicodeString {
    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let align = Self::alignment(e.syntax());
        e.align(align);
        let bytes = self.0.as_deref().map_or(0, |s| s.encode_utf16().count() * 2);
        let length = len_u16(Self::CTX, "Length", bytes)?;
        e.write_u16(length);
        e.write_u16(length);
        e.write_pointer(self.0.is_some());
        e.align_ndr64(align);
        Ok(())
    }

    fn encode_deferred(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        if let Some(s) = &self.0 {
            let count = s.encode_utf16().count();
            e.write_count(count)?;
            e.write_count(0)?;
            e.write_count(count)?;
            e.write_bytes(&utf16le(s));
        }
        Ok(())
    }
}

impl NdrDecode for RpcUnicodeString {
    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let align = Self::alignment(d.syntax());
        d.align(align)?;
        let length = d.read_u16()?;
        let maximum_length = d.read_u16()?;
        if length > maximum_length {
            return Err(crate::DecodeError::invalid_field(
                Self::CTX,
                "Length",
                format!("{length} is above MaximumLength {maximum_length}"),
            ));
        }
        let buffer = d.read_pointer()?;
        d.align_ndr64(align)?;
        // Until the deferred part, the string holds the counts its buffer must have.
        Ok(Self(
            (buffer != 0).then(|| format!("{}:{}", maximum_length / 2, length / 2)),
        ))
    }

    fn decode_deferred(&mut self, d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        if let Some(s) = &mut self.0 {
            let expected = s
                .split_once(':')
                .and_then(|(max, len)| Some((max.parse::<usize>().ok()?, len.parse::<usize>().ok()?)));
            let max_count = d.read_count()?;
            d.push_conformance(max_count);
            let len = decode_string_counts(Self::CTX, d)?;
            if expected != Some((max_count, len)) {
                return Err(crate::DecodeError::invalid_field(
                    Self::CTX,
                    "Buffer",
                    format!("{len} of {max_count} characters, for lengths of {expected:?} characters"),
                ));
            }
            *s = from_utf16le(Self::CTX, d.read_bytes(len * 2)?)?;
        }
        Ok(())
    }
}
