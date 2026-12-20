//! NDR type serialization version 1 ([MS-RPCE] 2.2.6): a constructed type marshaled on its own, behind a
//! common header and a private header, padded to 8 bytes. Activation properties use it.

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, ReadCursor};
use ironmsrpc_ndr::{NdrDecode, NdrDecoder, NdrEncode, NdrSyntax};

const VERSION: u8 = 1;
const LITTLE_ENDIAN: u8 = 0x10;
const COMMON_HEADER_LENGTH: u16 = 8;
const FILLER: u32 = 0xCCCC_CCCC;
/// Size of the common and private headers.
pub const HEADERS_SIZE: usize = 16;

/// Serializes `value` (NDR20) with its headers.
pub fn serialize<T: NdrEncode + ?Sized>(value: &T) -> EncodeResult<Vec<u8>> {
    let mut body = ironmsrpc_ndr::encode(NdrSyntax::Ndr20, value)?;
    body.resize(body.len().next_multiple_of(8), 0);
    let mut out = Vec::with_capacity(HEADERS_SIZE + body.len());
    out.push(VERSION);
    out.push(LITTLE_ENDIAN);
    out.extend_from_slice(&COMMON_HEADER_LENGTH.to_le_bytes());
    out.extend_from_slice(&FILLER.to_le_bytes());
    let len = u32::try_from(body.len())
        .map_err(|_| ironmsrpc_core::EncodeError::invalid_field("serialize", "ObjectBufferLength", "too large"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Deserializes a value from the start of `bytes`; returns it and the number of bytes consumed.
pub fn deserialize<T: NdrDecode>(bytes: &[u8]) -> DecodeResult<(T, usize)> {
    const CTX: &str = "type serialization";
    let src = &mut ReadCursor::new(bytes);
    if src.read_u8()? != VERSION {
        return Err(DecodeError::unsupported(CTX, "a version other than 1"));
    }
    if src.read_u8()? != LITTLE_ENDIAN {
        return Err(DecodeError::unsupported(CTX, "big-endian serialization"));
    }
    let header_length = usize::from(src.read_u16()?);
    if header_length < 8 {
        return Err(DecodeError::invalid_field(CTX, "CommonHeaderLength", "shorter than 8"));
    }
    src.advance(header_length - 4)?;
    let length = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
    let _filler = src.read_u32()?;
    let body = src.read_slice(length)?;
    let value = NdrDecoder::new(NdrSyntax::Ndr20, body).read_value()?;
    Ok((value, src.pos()))
}
