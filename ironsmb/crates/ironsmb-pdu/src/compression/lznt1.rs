//! LZNT1 ([MS-XCA] 2.5): 4096-byte chunks of flag groups, with a displacement/length split that grows with the
//! position in the chunk.

use super::matcher::Matcher;
use super::{copy_match, invalid};
use crate::DecodeResult;

const CHUNK: usize = 4096;
const COMPRESSED: u16 = 0x8000;
const SIGNATURE: u16 = 0x3000;

/// Bits of displacement in a compressed word at `offset` bytes into the chunk (`offset` > 0).
fn displacement_bits(offset: usize) -> u32 {
    let mut bits = 4;
    let mut rest = offset - 1;
    while rest >= 0x10 {
        rest >>= 1;
        bits += 1;
    }
    bits
}

/// Compresses `input`.
pub(crate) fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    let mut matcher = Matcher::new(input);
    for (index, chunk) in input.chunks(CHUNK).enumerate() {
        let base = index * CHUNK;
        let header_pos = out.len();
        out.extend_from_slice(&[0, 0]);
        let mut offset = 0;
        while offset < chunk.len() {
            let flag_pos = out.len();
            out.push(0);
            let mut flags = 0u8;
            for bit in 0..8 {
                if offset >= chunk.len() {
                    break;
                }
                let found = (offset > 0)
                    .then(|| {
                        let bits = displacement_bits(offset);
                        let max_len = (1usize << (16 - bits)) + 2;
                        matcher.find(base + offset, base + chunk.len(), max_len, offset.min(1 << bits), base)
                    })
                    .flatten();
                match found {
                    Some((len, distance)) => {
                        let bits = displacement_bits(offset);
                        let word = ((distance - 1) << (16 - bits)) | (len - 3);
                        out.extend_from_slice(&(word as u16).to_le_bytes());
                        flags |= 1 << bit;
                        offset += len;
                    }
                    None => {
                        out.push(chunk[offset]);
                        offset += 1;
                    }
                }
            }
            out[flag_pos] = flags;
        }
        let compressed_len = out.len() - header_pos;
        let header = if compressed_len < chunk.len() + 2 {
            COMPRESSED | SIGNATURE | (compressed_len - 3) as u16
        } else {
            // Stored: the chunk does not shrink.
            out.truncate(header_pos + 2);
            out.extend_from_slice(chunk);
            SIGNATURE | (chunk.len() + 2 - 3) as u16
        };
        out[header_pos..header_pos + 2].copy_from_slice(&header.to_le_bytes());
    }
    out
}

/// Decompresses `input`, which must produce `expected` bytes.
pub(crate) fn decompress(input: &[u8], expected: usize) -> DecodeResult<Vec<u8>> {
    let err = |reason: &'static str| invalid("LZNT1", reason);
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0;
    while pos + 2 <= input.len() {
        let header = u16::from_le_bytes([input[pos], input[pos + 1]]);
        if header == 0 {
            break;
        }
        let size = usize::from(header & 0x0FFF) + 3;
        let chunk = input.get(pos + 2..pos + size).ok_or_else(|| err("truncated chunk"))?;
        pos += size;
        let chunk_start = out.len();
        if header & COMPRESSED == 0 {
            if out.len() + chunk.len() > expected {
                return Err(err("more data than announced"));
            }
            out.extend_from_slice(chunk);
            continue;
        }
        let mut at = 0;
        while at < chunk.len() {
            let flags = chunk[at];
            at += 1;
            for bit in 0..8 {
                if at >= chunk.len() {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    if out.len() >= expected {
                        return Err(err("more data than announced"));
                    }
                    out.push(chunk[at]);
                    at += 1;
                } else {
                    let word = chunk.get(at..at + 2).ok_or_else(|| err("truncated word"))?;
                    let word = usize::from(u16::from_le_bytes([word[0], word[1]]));
                    at += 2;
                    let offset = out.len() - chunk_start;
                    if offset == 0 {
                        return Err(err("a match at the start of a chunk"));
                    }
                    let bits = displacement_bits(offset);
                    let distance = (word >> (16 - bits)) + 1;
                    let length = (word & ((1 << (16 - bits)) - 1)) + 3;
                    if distance > offset {
                        return Err(err("a match before the chunk"));
                    }
                    copy_match(&mut out, distance, length, expected).map_err(err)?;
                }
            }
        }
    }
    if out.len() == expected {
        Ok(out)
    } else {
        Err(err("less data than announced"))
    }
}
