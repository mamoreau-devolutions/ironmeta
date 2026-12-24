//! The frames of the .NET NegotiateStream protocol (\[MS-NNS\]).
//!
//! Each side sends the tokens of its security package in [`Handshake`] frames, then the data that the package protected
//! in frames of [`write_data`].

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};

/// The most bytes that a data frame holds.
pub const MAX_DATA: usize = 0xFC30;

const CONTEXT: &str = "negotiate stream";

/// A frame of the authentication.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Handshake<'a> {
    /// A token that another one follows.
    InProgress(&'a [u8]),
    /// The last token of the sender, which may be empty: its side is authenticated.
    Done(&'a [u8]),
    /// The sender refuses: an HRESULT, or 0x6FE when the protection is not what it requires.
    Error(u32),
}

impl core::fmt::Debug for Handshake<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InProgress(token) => write!(f, "InProgress({} bytes)", token.len()),
            Self::Done(token) => write!(f, "Done({} bytes)", token.len()),
            Self::Error(code) => write!(f, "Error(0x{code:08X})"),
        }
    }
}

impl<'a> Handshake<'a> {
    /// Reads the frame at the start of `bytes`, and gives it with its length; `None` when more bytes are needed.
    pub fn read(bytes: &'a [u8]) -> DecodeResult<Option<(Self, usize)>> {
        let Some((&kind, _)) = bytes.split_first() else {
            return Ok(None);
        };
        if !(0x14..=0x16).contains(&kind) {
            return Err(DecodeError::unsupported(
                CONTEXT,
                format!("handshake message 0x{kind:02X}"),
            ));
        }
        // The version is ignored, as the specification asks.
        let [_, _, _, high, low, rest @ ..] = bytes else {
            return Ok(None);
        };
        let size = usize::from(u16::from_be_bytes([*high, *low]));
        let Some(payload) = rest.get(..size) else {
            return Ok(None);
        };
        let frame = match kind {
            0x14 => Self::Done(payload),
            0x16 if payload.is_empty() => {
                return Err(DecodeError::invalid_field(CONTEXT, "token", "it is empty"));
            }
            0x16 => Self::InProgress(payload),
            _ => match payload {
                [_, _, _, _, a, b, c, d] => Self::Error(u32::from_be_bytes([*a, *b, *c, *d])),
                _ => {
                    return Err(DecodeError::invalid_field(
                        CONTEXT,
                        "error",
                        "it is not eight bytes long",
                    ));
                }
            },
        };
        Ok(Some((frame, 5 + size)))
    }

    /// Appends the frame to `buf`.
    pub fn write(&self, buf: &mut Vec<u8>) -> EncodeResult<()> {
        let error;
        let (kind, payload) = match self {
            Self::InProgress([]) => return Err(EncodeError::invalid_field(CONTEXT, "token", "it is empty")),
            Self::InProgress(token) => (0x16, *token),
            Self::Done(token) => (0x14, *token),
            // Big-endian, as .NET writes it: the most significant byte first over all eight bytes.
            Self::Error(code) => {
                error = u64::from(*code).to_be_bytes();
                (0x15, error.as_slice())
            }
        };
        let size = u16::try_from(payload.len())
            .map_err(|_| EncodeError::invalid_field(CONTEXT, "token", "it is larger than 65535 bytes"))?;
        buf.extend([kind, 1, 0]);
        buf.extend(size.to_be_bytes());
        buf.extend_from_slice(payload);
        Ok(())
    }
}

/// Reads the protected data at the start of `bytes`, and gives it with the length of its frame; `None` when more bytes
/// are needed.
pub fn read_data(bytes: &[u8]) -> DecodeResult<Option<(&[u8], usize)>> {
    let Some((size, rest)) = bytes.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let size = usize::try_from(u32::from_le_bytes(*size)).unwrap_or(usize::MAX);
    if size > MAX_DATA {
        return Err(DecodeError::invalid_field(
            CONTEXT,
            "data",
            format!("a size of {size} bytes"),
        ));
    }
    Ok(rest.get(..size).map(|data| (data, 4 + size)))
}

/// Appends a frame that holds `data`, at most [`MAX_DATA`] bytes that the security package protected.
pub fn write_data(buf: &mut Vec<u8>, data: &[u8]) -> EncodeResult<()> {
    let size = u32::try_from(data.len())
        .ok()
        .filter(|_| data.len() <= MAX_DATA)
        .ok_or_else(|| EncodeError::invalid_field(CONTEXT, "data", format!("it is larger than {MAX_DATA} bytes")))?;
    buf.extend(size.to_le_bytes());
    buf.extend_from_slice(data);
    Ok(())
}
