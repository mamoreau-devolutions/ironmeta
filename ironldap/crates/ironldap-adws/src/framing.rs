//! The records of the .NET message framing protocol (\[MC-NMF\]), as a duplex session uses them.

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult};

/// The mode of a session with many messages both ways.
pub const MODE_DUPLEX: u8 = 2;
/// The encoding of \[MC-NBFSE\]: binary XML, with a string table in each message.
pub const ENCODING_BINARY_SESSION: u8 = 8;
/// The upgrade to a stream protected by \[MS-NNS\].
pub const UPGRADE_NEGOTIATE: &str = "application/negotiate";

/// The longest URI or content type that is accepted.
const MAX_STRING: usize = 2048;
/// The most bytes that a size takes.
const MAX_SIZE_LEN: usize = 5;

/// A record of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Record<'a> {
    Version {
        major: u8,
        minor: u8,
    },
    Mode(u8),
    /// The URI that the messages are for.
    Via(&'a str),
    KnownEncoding(u8),
    /// The content type of the messages.
    ExtensibleEncoding(&'a str),
    /// A whole message.
    SizedEnvelope(&'a [u8]),
    End,
    /// The URI of an error; the sender then closes the connection.
    Fault(&'a str),
    UpgradeRequest(&'a str),
    UpgradeResponse,
    PreambleAck,
    PreambleEnd,
}

impl<'a> Record<'a> {
    /// Reads the record at the start of `bytes`, and gives it with its length; `None` when more bytes are needed.
    ///
    /// An envelope of more than `max_envelope` bytes is refused as soon as its size is known.
    pub fn read(bytes: &'a [u8], max_envelope: usize) -> DecodeResult<Option<(Self, usize)>> {
        let Some((&kind, rest)) = bytes.split_first() else {
            return Ok(None);
        };
        let simple = |record| Ok(Some((record, 1)));
        match kind {
            0x00 => Ok(match rest {
                [major, minor, ..] => Some((
                    Self::Version {
                        major: *major,
                        minor: *minor,
                    },
                    3,
                )),
                _ => None,
            }),
            0x01 => Ok(rest.first().map(|mode| (Self::Mode(*mode), 2))),
            0x02 => read_text(rest, "via", Self::Via),
            0x03 => Ok(rest.first().map(|encoding| (Self::KnownEncoding(*encoding), 2))),
            0x04 => read_text(rest, "content type", Self::ExtensibleEncoding),
            0x06 => {
                Ok(read_sized(rest, "envelope", max_envelope)?
                    .map(|(payload, len)| (Self::SizedEnvelope(payload), len)))
            }
            0x07 => simple(Self::End),
            0x08 => read_text(rest, "fault", Self::Fault),
            0x09 => read_text(rest, "upgrade", Self::UpgradeRequest),
            0x0A => simple(Self::UpgradeResponse),
            0x0B => simple(Self::PreambleAck),
            0x0C => simple(Self::PreambleEnd),
            _ => Err(DecodeError::unsupported(CONTEXT, format!("record 0x{kind:02X}"))),
        }
    }

    /// Appends the record to `buf`.
    pub fn write(&self, buf: &mut Vec<u8>) -> EncodeResult<()> {
        match self {
            Self::Version { major, minor } => buf.extend([0x00, *major, *minor]),
            Self::Mode(mode) => buf.extend([0x01, *mode]),
            Self::Via(uri) => write_sized(buf, 0x02, "via", uri.as_bytes())?,
            Self::KnownEncoding(encoding) => buf.extend([0x03, *encoding]),
            Self::ExtensibleEncoding(name) => write_sized(buf, 0x04, "content type", name.as_bytes())?,
            Self::SizedEnvelope(payload) => write_sized(buf, 0x06, "envelope", payload)?,
            Self::End => buf.push(0x07),
            Self::Fault(uri) => write_sized(buf, 0x08, "fault", uri.as_bytes())?,
            Self::UpgradeRequest(name) => write_sized(buf, 0x09, "upgrade", name.as_bytes())?,
            Self::UpgradeResponse => buf.push(0x0A),
            Self::PreambleAck => buf.push(0x0B),
            Self::PreambleEnd => buf.push(0x0C),
        }
        Ok(())
    }
}

/// The records that open a duplex session with the binary encoding, up to the request to protect the stream.
///
/// The server answers with [`Record::UpgradeResponse`]; the handshake of [`crate::negotiate`] follows, then
/// [`Record::PreambleEnd`], which the server acknowledges.
pub fn preamble(via: &str) -> EncodeResult<Vec<u8>> {
    let mut buf = Vec::new();
    for record in [
        Record::Version { major: 1, minor: 0 },
        Record::Mode(MODE_DUPLEX),
        Record::Via(via),
        Record::KnownEncoding(ENCODING_BINARY_SESSION),
        Record::UpgradeRequest(UPGRADE_NEGOTIATE),
    ] {
        record.write(&mut buf)?;
    }
    Ok(buf)
}

const CONTEXT: &str = "message framing";

fn read_text<'a>(
    bytes: &'a [u8],
    field: &'static str,
    record: fn(&'a str) -> Record<'a>,
) -> DecodeResult<Option<(Record<'a>, usize)>> {
    let Some((value, len)) = read_sized(bytes, field, MAX_STRING)? else {
        return Ok(None);
    };
    let value = str::from_utf8(value).map_err(|_| DecodeError::invalid_field(CONTEXT, field, "it is not UTF-8"))?;
    Ok(Some((record(value), len)))
}

/// Reads a size and as many bytes; the length that it gives counts the type of the record too.
fn read_sized<'a>(bytes: &'a [u8], field: &'static str, max: usize) -> DecodeResult<Option<(&'a [u8], usize)>> {
    let Some((size, size_len)) = read_size(bytes)? else {
        return Ok(None);
    };
    if size == 0 || size > max {
        return Err(DecodeError::invalid_field(
            CONTEXT,
            field,
            format!("a size of {size} bytes"),
        ));
    }
    let payload = bytes.get(size_len..).and_then(|rest| rest.get(..size));
    Ok(payload.map(|payload| (payload, 1 + size_len + size)))
}

/// Reads a `MultiByteInt31` and gives it with its length; `None` when more bytes are needed.
pub(crate) fn read_size(bytes: &[u8]) -> DecodeResult<Option<(usize, usize)>> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().take(MAX_SIZE_LEN).enumerate() {
        value |= u64::from(byte & 0x7F) << (7 * index);
        if byte & 0x80 == 0 {
            return i32::try_from(value)
                .ok()
                .and_then(|value| usize::try_from(value).ok())
                .map(|value| Some((value, index + 1)))
                .ok_or_else(|| DecodeError::invalid_field(CONTEXT, "size", "it has more than 31 bits"));
        }
    }
    if bytes.len() < MAX_SIZE_LEN {
        Ok(None)
    } else {
        Err(DecodeError::invalid_field(
            CONTEXT,
            "size",
            "it has more than five bytes",
        ))
    }
}

/// Appends a `MultiByteInt31`.
pub(crate) fn write_size(buf: &mut Vec<u8>, field: &'static str, size: usize) -> EncodeResult<()> {
    let mut rest =
        i32::try_from(size).map_err(|_| EncodeError::invalid_field(CONTEXT, field, "it is larger than 2 GiB"))?;
    loop {
        let low = u8::try_from(rest & 0x7F).unwrap_or_default();
        rest >>= 7;
        if rest == 0 {
            buf.push(low);
            return Ok(());
        }
        buf.push(low | 0x80);
    }
}

fn write_sized(buf: &mut Vec<u8>, kind: u8, field: &'static str, value: &[u8]) -> EncodeResult<()> {
    if value.is_empty() {
        return Err(EncodeError::invalid_field(CONTEXT, field, "it is empty"));
    }
    buf.push(kind);
    write_size(buf, field, value.len())?;
    buf.extend_from_slice(value);
    Ok(())
}
