//! The LZ4 block format ([MS-SMB2] 2.2.3.1.3 refers to [LZ4]): sequences of a token, literals, a 16-bit
//! offset and a match length. SMB carries the uncompressed size next to the block (`OriginalPayloadSize` or
//! `OriginalCompressedSegmentSize`), so no frame is used.

use super::matcher::Matcher;
use super::{copy_match, invalid};
use crate::DecodeResult;

const MIN_MATCH: usize = 4;
const MAX_DISTANCE: usize = 0xFFFF;
/// The last five bytes are always literals.
const LAST_LITERALS: usize = 5;
/// A match starts at least twelve bytes before the end of the block.
const MF_LIMIT: usize = 12;

fn push_length(out: &mut Vec<u8>, mut rest: usize) {
    while rest >= 255 {
        out.push(255);
        rest -= 255;
    }
    out.push(rest as u8);
}

fn push_sequence(out: &mut Vec<u8>, literals: &[u8], following: Option<(usize, usize)>) {
    let match_length = following.map_or(0, |(len, _)| len - MIN_MATCH);
    let token = (literals.len().min(15) << 4) | match_length.min(15);
    out.push(token as u8);
    if literals.len() >= 15 {
        push_length(out, literals.len() - 15);
    }
    out.extend_from_slice(literals);
    if let Some((_, distance)) = following {
        out.extend_from_slice(&(distance as u16).to_le_bytes());
        if match_length >= 15 {
            push_length(out, match_length - 15);
        }
    }
}

/// Compresses `input` into one LZ4 block.
pub(crate) fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    let match_end = input.len().saturating_sub(LAST_LITERALS);
    let start_limit = input.len().saturating_sub(MF_LIMIT);
    let mut matcher = Matcher::new(input);
    let mut anchor = 0;
    let mut pos = 0;
    while pos < start_limit {
        match matcher.find(pos, match_end, usize::MAX, MAX_DISTANCE, 0) {
            Some((len, distance)) if len >= MIN_MATCH => {
                push_sequence(&mut out, &input[anchor..pos], Some((len, distance)));
                pos += len;
                anchor = pos;
            }
            _ => pos += 1,
        }
    }
    push_sequence(&mut out, &input[anchor..], None);
    out
}

fn read_length(data: &[u8], at: &mut usize, mut length: usize) -> Result<usize, &'static str> {
    if length != 15 {
        return Ok(length);
    }
    loop {
        let byte = *data.get(*at).ok_or("a truncated length")?;
        *at += 1;
        length = length.checked_add(usize::from(byte)).ok_or("a length too large")?;
        if byte != 255 {
            return Ok(length);
        }
    }
}

/// Decompresses one LZ4 block, which must give exactly `expected` bytes.
pub(crate) fn decompress(data: &[u8], expected: usize) -> DecodeResult<Vec<u8>> {
    decode(data, expected).map_err(|reason| invalid("LZ4", reason))
}

fn decode(data: &[u8], expected: usize) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(expected);
    let mut at = 0;
    loop {
        let token = *data.get(at).ok_or("a truncated block")?;
        at += 1;
        let literals = read_length(data, &mut at, usize::from(token >> 4))?;
        let end = at
            .checked_add(literals)
            .filter(|&end| end <= data.len())
            .ok_or("truncated literals")?;
        if literals > expected - out.len() {
            return Err("more data than announced");
        }
        out.extend_from_slice(&data[at..end]);
        at = end;
        if at == data.len() {
            break;
        }
        let offset = data.get(at..at + 2).ok_or("a truncated offset")?;
        let distance = usize::from(u16::from_le_bytes([offset[0], offset[1]]));
        at += 2;
        let length = read_length(data, &mut at, usize::from(token & 0x0F))? + MIN_MATCH;
        copy_match(&mut out, distance, length, expected)?;
    }
    if out.len() != expected {
        return Err("less data than announced");
    }
    Ok(out)
}
