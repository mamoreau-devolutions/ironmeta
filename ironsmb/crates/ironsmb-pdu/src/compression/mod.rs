//! SMB 3.1.1 compression ([MS-SMB2] 2.2.42, 3.1.4.4, 3.1.5.3) and the algorithms of [MS-XCA]: plain LZ77,
//! LZ77+Huffman, LZNT1 and Pattern_V1, and the LZ4 block format.
//!
//! [`compress_message`] turns an SMB2 message (a single message or a whole compound) into a compressed frame
//! (`0xFC 'S' 'M' 'B'`) when that makes it smaller; [`decompress_message`] reverses it.

mod huffman;
mod lz4;
mod lz77;
mod lznt1;
mod matcher;

use ironsmb_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

use crate::transform::COMPRESSION_PROTOCOL_ID;

/// A compression algorithm ([MS-SMB2] 2.2.3.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompressionAlgorithm(pub u16);

impl CompressionAlgorithm {
    pub const NONE: Self = Self(0x0000);
    pub const LZNT1: Self = Self(0x0001);
    pub const LZ77: Self = Self(0x0002);
    pub const LZ77_HUFFMAN: Self = Self(0x0003);
    pub const PATTERN_V1: Self = Self(0x0004);
    pub const LZ4: Self = Self(0x0005);

    /// What this crate implements, in its order of preference: LZ77 is fast, LZ77+Huffman, LZNT1 and LZ4 follow,
    /// and Pattern_V1 (runs of one byte) only works in chained compression.
    pub const SUPPORTED: [Self; 5] = [Self::LZ77, Self::LZ77_HUFFMAN, Self::LZNT1, Self::LZ4, Self::PATTERN_V1];

    /// `true` for the algorithms that compress arbitrary data (LZNT1, LZ77, LZ77+Huffman, LZ4), which this crate
    /// can both compress and decompress.
    pub fn is_lz(self) -> bool {
        matches!(self, Self::LZNT1 | Self::LZ77 | Self::LZ77_HUFFMAN | Self::LZ4)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::NONE => "none",
            Self::LZNT1 => "LZNT1",
            Self::LZ77 => "LZ77",
            Self::LZ77_HUFFMAN => "LZ77+Huffman",
            Self::PATTERN_V1 => "Pattern_V1",
            Self::LZ4 => "LZ4",
            _ => "unknown",
        }
    }
}

/// `SMB2_COMPRESSION_CAPABILITIES_FLAG_CHAINED`.
pub const COMPRESSION_CAPABILITIES_FLAG_CHAINED: u32 = 0x0000_0001;

/// `SMB2_COMPRESSION_FLAG_CHAINED` in a transform or payload header.
const FLAG_CHAINED: u16 = 0x0001;

/// The data of an `SMB2_COMPRESSION_CAPABILITIES` negotiate context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionCapabilities {
    /// In order of preference.
    pub algorithms: Vec<CompressionAlgorithm>,
    /// Chained compression (`SMB2_COMPRESSION_CAPABILITIES_FLAG_CHAINED`).
    pub chained: bool,
}

impl CompressionCapabilities {
    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_u16(u16::try_from(self.algorithms.len()).unwrap_or(u16::MAX));
        dst.write_u16(0);
        dst.write_u32(if self.chained {
            COMPRESSION_CAPABILITIES_FLAG_CHAINED
        } else {
            0
        });
        for algorithm in &self.algorithms {
            dst.write_u16(algorithm.0);
        }
        dst.into_inner()
    }

    pub fn decode(data: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(data);
        let count = usize::from(src.read_u16()?);
        src.read_u16()?;
        let flags = src.read_u32()?;
        let algorithms = (0..count)
            .map(|_| src.read_u16().map(CompressionAlgorithm))
            .collect::<DecodeResult<_>>()?;
        Ok(Self {
            algorithms,
            chained: flags & COMPRESSION_CAPABILITIES_FLAG_CHAINED != 0,
        })
    }
}

fn invalid(algorithm: &'static str, reason: &str) -> DecodeError {
    DecodeError::invalid_field("compressed data", algorithm, reason)
}

/// Appends `length` bytes copied from `distance` bytes back, one at a time (the source may overlap the copy).
fn copy_match(out: &mut Vec<u8>, distance: usize, length: usize, limit: usize) -> Result<(), &'static str> {
    if distance == 0 || distance > out.len() {
        return Err("a match before the start of the data");
    }
    if length > limit - out.len() {
        return Err("more data than announced");
    }
    let start = out.len() - distance;
    if distance >= length {
        out.extend_from_within(start..start + length);
    } else {
        for i in 0..length {
            out.push(out[start + i]);
        }
    }
    Ok(())
}

/// Compresses `data` with an LZ algorithm; `None` for the others.
pub fn compress(algorithm: CompressionAlgorithm, data: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        CompressionAlgorithm::LZ77 => Some(lz77::compress(data)),
        CompressionAlgorithm::LZ77_HUFFMAN => Some(huffman::compress(data)),
        CompressionAlgorithm::LZNT1 => Some(lznt1::compress(data)),
        CompressionAlgorithm::LZ4 => Some(lz4::compress(data)),
        _ => None,
    }
}

/// Decompresses `data`, compressed with an LZ algorithm, which must give exactly `expected` bytes.
pub fn decompress(algorithm: CompressionAlgorithm, data: &[u8], expected: usize) -> DecodeResult<Vec<u8>> {
    match algorithm {
        CompressionAlgorithm::LZ77 => lz77::decompress(data, expected),
        CompressionAlgorithm::LZ77_HUFFMAN => huffman::decompress(data, expected),
        CompressionAlgorithm::LZNT1 => lznt1::decompress(data, expected),
        CompressionAlgorithm::LZ4 => lz4::decompress(data, expected),
        other => Err(DecodeError::unsupported("compressed data", other.name())),
    }
}

/// What a connection negotiated, for [`compress_message`] and [`decompress_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionContext {
    /// `Connection.CompressionIds`, in the server's order.
    pub algorithms: Vec<CompressionAlgorithm>,
    /// `Connection.SupportsChainedCompression`.
    pub chained: bool,
}

impl CompressionContext {
    /// The algorithms this crate implements, chained.
    pub fn supported() -> Self {
        Self {
            algorithms: CompressionAlgorithm::SUPPORTED.to_vec(),
            chained: true,
        }
    }

    /// What a server keeps of a client's offer ([MS-SMB2] 3.3.5.4): the algorithms both implement, in the client's
    /// order, and chaining when both support it. `None` when nothing is in common.
    pub fn negotiate(offer: &CompressionCapabilities, ours: &Self) -> Option<Self> {
        let algorithms: Vec<_> = offer
            .algorithms
            .iter()
            .copied()
            .filter(|a| ours.algorithms.contains(a))
            .collect();
        let chained = offer.chained && ours.chained;
        // Pattern_V1 alone compresses nothing unchained.
        let useful = algorithms
            .iter()
            .any(|a| a.is_lz() || (chained && *a == CompressionAlgorithm::PATTERN_V1));
        useful.then_some(Self { algorithms, chained })
    }

    /// The algorithm used for the LZ part.
    fn lz(&self) -> Option<CompressionAlgorithm> {
        self.algorithms.iter().copied().find(|a| a.is_lz())
    }

    fn has_pattern(&self) -> bool {
        self.chained && self.algorithms.contains(&CompressionAlgorithm::PATTERN_V1)
    }
}

/// Runs of a single byte of at least 64 bytes at the start and at the end of `data` ([MS-SMB2] 3.1.4.4.1).
fn scan_patterns(data: &[u8]) -> ((u8, usize), (u8, usize)) {
    let Some((&first, &last)) = data.first().zip(data.last()) else {
        return ((0, 0), (0, 0));
    };
    let forward = data.iter().take_while(|&&b| b == first).count();
    let forward = if forward < 64 { 0 } else { forward };
    if forward == data.len() {
        return ((first, forward), (0, 0));
    }
    let backward = data.iter().rev().take_while(|&&b| b == last).count();
    let backward = if backward < 64 { 0 } else { backward };
    ((first, forward), (last, backward))
}

fn push_payload_header(out: &mut Vec<u8>, algorithm: CompressionAlgorithm, length: usize) {
    let flags = if out.len() == 8 { FLAG_CHAINED } else { 0 };
    out.extend_from_slice(&algorithm.0.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
}

fn push_pattern(out: &mut Vec<u8>, (pattern, repetitions): (u8, usize)) {
    push_payload_header(out, CompressionAlgorithm::PATTERN_V1, 8);
    out.extend_from_slice(&[pattern, 0, 0, 0]);
    out.extend_from_slice(&u32::try_from(repetitions).unwrap_or(u32::MAX).to_le_bytes());
}

/// Compresses an SMB2 message ([MS-SMB2] 3.1.4.4), leaving its first `keep` bytes as they are (for example the
/// SMB2 header and the fixed part of a WRITE request, as Windows does). `None` when the message does not shrink, or
/// when nothing can compress it.
pub fn compress_message(message: &[u8], keep: usize, context: &CompressionContext) -> Option<Vec<u8>> {
    let size = u32::try_from(message.len()).ok()?;
    let keep = keep.min(message.len());
    let (head, data) = message.split_at(keep);
    let lz = context.lz();
    let mut out = Vec::with_capacity(message.len() / 2 + 64);
    out.extend_from_slice(&COMPRESSION_PROTOCOL_ID);
    out.extend_from_slice(&size.to_le_bytes());

    if !context.chained {
        let algorithm = lz?;
        let compressed = compress(algorithm, data)?;
        if compressed.len() >= data.len() {
            return None;
        }
        out.extend_from_slice(&algorithm.0.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u32::try_from(keep).ok()?.to_le_bytes());
        // OriginalCompressedSegmentSize is the size of the compressed part.
        out[4..8].copy_from_slice(&u32::try_from(data.len()).ok()?.to_le_bytes());
        out.extend_from_slice(head);
        out.extend_from_slice(&compressed);
        return (out.len() < message.len()).then_some(out);
    }

    if !head.is_empty() {
        push_payload_header(&mut out, CompressionAlgorithm::NONE, head.len());
        out.extend_from_slice(head);
    }
    let (forward, backward) = if context.has_pattern() && data.len() > 32 {
        scan_patterns(data)
    } else {
        ((0, 0), (0, 0))
    };
    if forward.1 > 0 {
        push_pattern(&mut out, forward);
    }
    let middle = &data[forward.1..data.len() - backward.1];
    if !middle.is_empty() {
        let compressed = lz
            .filter(|_| middle.len() > 1024)
            .and_then(|algorithm| compress(algorithm, middle).map(|c| (algorithm, c)))
            .filter(|(_, c)| c.len() + 4 < middle.len());
        match compressed {
            Some((algorithm, compressed)) => {
                push_payload_header(&mut out, algorithm, compressed.len() + 4);
                out.extend_from_slice(&u32::try_from(middle.len()).ok()?.to_le_bytes());
                out.extend_from_slice(&compressed);
            }
            None => {
                push_payload_header(&mut out, CompressionAlgorithm::NONE, middle.len());
                out.extend_from_slice(middle);
            }
        }
    }
    if backward.1 > 0 {
        push_pattern(&mut out, backward);
    }
    (out.len() < message.len()).then_some(out)
}

/// Decompresses a compressed frame (`0xFC 'S' 'M' 'B'`) into the SMB2 message it carries ([MS-SMB2] 3.1.5.3 and
/// 3.2.5.1.10 / 3.3.5.2.x), refusing an algorithm `context` did not negotiate and messages over `max_size` bytes.
pub fn decompress_message(frame: &[u8], context: &CompressionContext, max_size: usize) -> DecodeResult<Vec<u8>> {
    let err = |reason: &str| DecodeError::invalid_field("COMPRESSION_TRANSFORM_HEADER", "payload", reason);
    let mut src = ReadCursor::new(frame);
    if src.read_slice(4)? != COMPRESSION_PROTOCOL_ID {
        return Err(err("not a compressed message"));
    }
    let original = src.read_u32()? as usize;
    if frame.len() < 12 {
        return Err(DecodeError::not_enough_bytes(
            "COMPRESSION_TRANSFORM_HEADER",
            frame.len(),
            12,
        ));
    }
    let flags = u16::from_le_bytes([frame[10], frame[11]]);
    let allowed = |algorithm: CompressionAlgorithm| {
        algorithm == CompressionAlgorithm::NONE || context.algorithms.contains(&algorithm)
    };

    if flags & FLAG_CHAINED == 0 {
        // SMB2_COMPRESSION_TRANSFORM_HEADER_UNCHAINED.
        let algorithm = CompressionAlgorithm(src.read_u16()?);
        src.read_u16()?;
        let offset = src.read_u32()? as usize;
        if !algorithm.is_lz() || !allowed(algorithm) {
            return Err(err("an algorithm that was not negotiated"));
        }
        if offset.saturating_add(original) > max_size {
            return Err(err("too large"));
        }
        let head = src.read_slice(offset)?;
        let rest = src.remaining();
        let mut message = Vec::with_capacity(offset + original);
        message.extend_from_slice(head);
        message.extend_from_slice(&decompress(algorithm, rest, original)?);
        return Ok(message);
    }

    if !context.chained {
        return Err(err("chained compression was not negotiated"));
    }
    if original > max_size {
        return Err(err("too large"));
    }
    let mut message = Vec::with_capacity(original);
    while src.remaining().len() >= 8 {
        let algorithm = CompressionAlgorithm(src.read_u16()?);
        src.read_u16()?;
        let length = src.read_u32()? as usize;
        let payload = src.read_slice(length)?;
        if !allowed(algorithm) {
            return Err(err("an algorithm that was not negotiated"));
        }
        let room = original - message.len();
        match algorithm {
            CompressionAlgorithm::NONE => {
                if payload.len() > room {
                    return Err(err("more data than announced"));
                }
                message.extend_from_slice(payload);
            }
            CompressionAlgorithm::PATTERN_V1 => {
                let mut pattern = ReadCursor::new(payload);
                let byte = pattern.read_u8()?;
                pattern.read_slice(3)?;
                let repetitions = pattern.read_u32()? as usize;
                if repetitions > room {
                    return Err(err("more data than announced"));
                }
                message.resize(message.len() + repetitions, byte);
            }
            algorithm if algorithm.is_lz() => {
                let mut lz = ReadCursor::new(payload);
                let size = lz.read_u32()? as usize;
                if size > room {
                    return Err(err("more data than announced"));
                }
                message.extend_from_slice(&decompress(algorithm, lz.remaining(), size)?);
            }
            _ => return Err(err("an unsupported algorithm")),
        }
    }
    if message.len() != original {
        return Err(err("less data than announced"));
    }
    Ok(message)
}

#[cfg(test)]
mod tests;
