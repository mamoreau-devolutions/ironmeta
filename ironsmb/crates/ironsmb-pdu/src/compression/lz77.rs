//! Plain LZ77 ([MS-XCA] 2.3 and 2.4).

use super::matcher::Matcher;
use super::{copy_match, invalid};
use crate::DecodeResult;

const MAX_DISTANCE: usize = 1 << 13;

/// Compresses `input`.
pub(crate) fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 8);
    let mut matcher = Matcher::new(input);
    let mut flags: u32 = 0;
    let mut flag_count = 0;
    let mut flag_pos = 0;
    out.extend_from_slice(&[0; 4]);
    let mut last_half_byte: Option<usize> = None;
    let mut pos = 0;

    while pos < input.len() {
        match matcher.find(pos, input.len(), usize::MAX, MAX_DISTANCE, 0) {
            None => {
                out.push(input[pos]);
                pos += 1;
                flags <<= 1;
            }
            Some((len, distance)) => {
                let length = len - 3;
                let mut token = u16::try_from((distance - 1) << 3).unwrap_or(!7);
                if length < 7 {
                    token |= length as u16;
                    out.extend_from_slice(&token.to_le_bytes());
                } else {
                    token |= 7;
                    out.extend_from_slice(&token.to_le_bytes());
                    let length = length - 7;
                    let extra = match last_half_byte.take() {
                        None => {
                            last_half_byte = Some(out.len());
                            out.push(length.min(15) as u8);
                            length >= 15
                        }
                        Some(at) => {
                            out[at] |= (length.min(15) as u8) << 4;
                            length >= 15
                        }
                    };
                    if extra {
                        let length = length - 15;
                        if length < 255 {
                            out.push(length as u8);
                        } else {
                            out.push(255);
                            let total = length + 15 + 7;
                            match u16::try_from(total) {
                                Ok(total) => out.extend_from_slice(&total.to_le_bytes()),
                                Err(_) => {
                                    out.extend_from_slice(&[0, 0]);
                                    out.extend_from_slice(&u32::try_from(total).unwrap_or(u32::MAX).to_le_bytes());
                                }
                            }
                        }
                    }
                }
                pos += len;
                flags = (flags << 1) | 1;
            }
        }
        flag_count += 1;
        if flag_count == 32 {
            out[flag_pos..flag_pos + 4].copy_from_slice(&flags.to_le_bytes());
            flag_count = 0;
            flag_pos = out.len();
            out.extend_from_slice(&[0; 4]);
        }
    }
    // The unused flags are ones: a decoder reading one sees the end of the input.
    let flags = if flag_count == 0 {
        u32::MAX
    } else {
        (flags << (32 - flag_count)) | ((1u32 << (32 - flag_count)) - 1)
    };
    out[flag_pos..flag_pos + 4].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Decompresses `input`, which must produce `expected` bytes.
pub(crate) fn decompress(input: &[u8], expected: usize) -> DecodeResult<Vec<u8>> {
    let err = |reason: &str| invalid("LZ77", reason);
    let read = |pos: usize, n: usize| input.get(pos..pos + n).ok_or_else(|| err("truncated"));
    let mut out = Vec::with_capacity(expected);
    let mut flags: u32 = 0;
    let mut flag_count = 0;
    let mut pos = 0;
    let mut last_half_byte: Option<usize> = None;

    loop {
        if flag_count == 0 {
            if pos == input.len() {
                break;
            }
            flags = u32::from_le_bytes(read(pos, 4)?.try_into().map_err(|_| err("truncated"))?);
            pos += 4;
            flag_count = 32;
        }
        flag_count -= 1;
        if flags & (1 << flag_count) == 0 {
            if pos == input.len() {
                break;
            }
            if out.len() >= expected {
                return Err(err("more data than announced"));
            }
            out.push(input[pos]);
            pos += 1;
            continue;
        }
        if pos == input.len() {
            break;
        }
        let token = u16::from_le_bytes([read(pos, 2)?[0], read(pos, 2)?[1]]);
        pos += 2;
        let distance = usize::from(token >> 3) + 1;
        let mut length = usize::from(token & 7);
        if length == 7 {
            length = match last_half_byte.take() {
                None => {
                    last_half_byte = Some(pos);
                    let value = usize::from(read(pos, 1)?[0] & 0x0F);
                    pos += 1;
                    value
                }
                Some(at) => usize::from(input[at] >> 4),
            };
            if length == 15 {
                length = usize::from(read(pos, 1)?[0]);
                pos += 1;
                if length == 255 {
                    let bytes = read(pos, 2)?;
                    length = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                    pos += 2;
                    if length == 0 {
                        let bytes = read(pos, 4)?;
                        length = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                        pos += 4;
                    }
                    // No match is longer than the output (and `length + 3` cannot overflow a 32-bit usize).
                    if length > expected {
                        return Err(err("match longer than the output"));
                    }
                    if length < 15 + 7 {
                        return Err(err("invalid match length"));
                    }
                    length -= 15 + 7;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        copy_match(&mut out, distance, length, expected).map_err(err)?;
    }
    if out.len() == expected {
        Ok(out)
    } else {
        Err(err("less data than announced"))
    }
}
