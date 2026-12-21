//! LZ77+Huffman ([MS-XCA] 2.1 and 2.2): LZ77 over 64 KiB blocks, each re-encoded with its own canonical Huffman
//! code of 512 symbols (literals, and matches by length and distance magnitude).

use super::matcher::Matcher;
use super::{copy_match, invalid};
use crate::DecodeResult;

const BLOCK: usize = 65536;
const SYMBOLS: usize = 512;
const MAX_BITS: u8 = 15;
const TABLE_BITS: u32 = 15;
const EOF: usize = 256;
const MAX_DISTANCE: usize = 65535;

#[derive(Clone, Copy)]
enum Token {
    Literal(u8),
    Match { len: usize, distance: usize },
}

fn high_bit(value: usize) -> usize {
    (usize::BITS - 1 - value.leading_zeros()) as usize
}

fn match_symbol(len: usize, distance: usize) -> usize {
    256 + (len - 3).min(15) + 16 * high_bit(distance)
}

/// Writes the bit stream as [MS-XCA] 2.1.4.3 does: 16-bit words, two of them reserved ahead of the bytes of long
/// match lengths, which the decoder reads where it would read its next word.
struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    free_bits: i32,
    next_word: u64,
    position1: usize,
    position2: usize,
}

impl<'a> BitWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        let position1 = out.len();
        out.extend_from_slice(&[0; 4]);
        Self {
            out,
            free_bits: 16,
            next_word: 0,
            position1,
            position2: position1 + 2,
        }
    }

    fn write_bits(&mut self, count: u8, bits: u32) {
        let count = i32::from(count);
        if self.free_bits >= count {
            self.free_bits -= count;
            self.next_word = (self.next_word << count) | u64::from(bits);
        } else {
            self.next_word = (self.next_word << self.free_bits) | u64::from(bits >> (count - self.free_bits));
            self.free_bits -= count;
            self.flush_word();
            self.free_bits += 16;
            self.next_word = u64::from(bits);
        }
    }

    fn flush_word(&mut self) {
        let word = (self.next_word & 0xFFFF) as u16;
        self.out[self.position1..self.position1 + 2].copy_from_slice(&word.to_le_bytes());
        self.position1 = self.position2;
        self.position2 = self.out.len();
        self.out.extend_from_slice(&[0, 0]);
    }

    fn write_byte(&mut self, byte: u8) {
        self.out.push(byte);
    }

    fn finish(mut self) {
        self.next_word <<= self.free_bits;
        let word = (self.next_word & 0xFFFF) as u16;
        self.out[self.position1..self.position1 + 2].copy_from_slice(&word.to_le_bytes());
        // The word at `position2` stays zero.
    }
}

/// Code lengths of at most 15 bits for the symbols with a count; every block has at least two symbols, so that
/// the code is complete as the decoder requires.
fn code_lengths(counts: &[u32; SYMBOLS]) -> [u8; SYMBOLS] {
    let mut counts = *counts;
    loop {
        let lengths = huffman_lengths(&counts);
        if lengths.iter().all(|&l| l <= MAX_BITS) {
            return lengths;
        }
        // Too deep: flatten the counts and try again.
        for count in counts.iter_mut().filter(|c| **c > 0) {
            *count = (*count >> 1).max(1);
        }
    }
}

fn huffman_lengths(counts: &[u32; SYMBOLS]) -> [u8; SYMBOLS] {
    // Nodes: leaves first, then internal ones; parent links give the depth.
    let mut weights: Vec<u64> = Vec::new();
    let mut leaf_of: Vec<usize> = Vec::new();
    for (symbol, &count) in counts.iter().enumerate() {
        if count > 0 {
            weights.push(u64::from(count));
            leaf_of.push(symbol);
        }
    }
    let leaves = weights.len();
    let mut parent = vec![usize::MAX; leaves];
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, usize)>> = weights
        .iter()
        .enumerate()
        .map(|(i, &w)| std::cmp::Reverse((w, i)))
        .collect();
    while heap.len() > 1 {
        let (Some(std::cmp::Reverse((wa, a))), Some(std::cmp::Reverse((wb, b)))) = (heap.pop(), heap.pop()) else {
            break;
        };
        let node = parent.len();
        parent.push(usize::MAX);
        parent[a] = node;
        parent[b] = node;
        heap.push(std::cmp::Reverse((wa + wb, node)));
    }
    let mut lengths = [0u8; SYMBOLS];
    for (leaf, &symbol) in leaf_of.iter().enumerate() {
        let mut depth = 0u32;
        let mut node = leaf;
        while parent[node] != usize::MAX {
            node = parent[node];
            depth += 1;
        }
        lengths[symbol] = u8::try_from(depth).unwrap_or(u8::MAX);
    }
    lengths
}

/// Canonical codes: by length, then by symbol, as the decoder's table assigns them.
fn canonical_codes(lengths: &[u8; SYMBOLS]) -> [u16; SYMBOLS] {
    let mut codes = [0u16; SYMBOLS];
    let mut code: u32 = 0;
    let mut previous = 0;
    for length in 1..=MAX_BITS {
        for symbol in 0..SYMBOLS {
            if lengths[symbol] == length {
                code <<= length - previous;
                previous = length;
                codes[symbol] = code as u16;
                code += 1;
            }
        }
    }
    codes
}

/// Compresses `input`.
pub(crate) fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 300);
    let mut matcher = Matcher::new(input);
    let mut block_start = 0;
    loop {
        let block_end = (block_start + BLOCK).min(input.len());
        let last = block_end == input.len();
        let mut tokens = Vec::new();
        let mut counts = [0u32; SYMBOLS];
        let mut pos = block_start;
        while pos < block_end {
            match matcher.find(pos, block_end, usize::MAX, MAX_DISTANCE, 0) {
                Some((len, distance)) => {
                    counts[match_symbol(len, distance)] += 1;
                    tokens.push(Token::Match { len, distance });
                    pos += len;
                }
                None => {
                    counts[usize::from(input[pos])] += 1;
                    tokens.push(Token::Literal(input[pos]));
                    pos += 1;
                }
            }
        }
        if last {
            counts[EOF] += 1;
        }
        // A code needs two symbols to be complete.
        while counts.iter().filter(|&&c| c > 0).count() < 2 {
            let unused = counts.iter().position(|&c| c == 0).unwrap_or(0);
            counts[unused] = 1;
        }
        let lengths = code_lengths(&counts);
        let codes = canonical_codes(&lengths);
        for pair in lengths.chunks(2) {
            out.push(pair[0] | (pair[1] << 4));
        }
        let mut writer = BitWriter::new(&mut out);
        let put = |writer: &mut BitWriter<'_>, symbol: usize| {
            writer.write_bits(lengths[symbol], u32::from(codes[symbol]));
        };
        for token in tokens {
            match token {
                Token::Literal(byte) => put(&mut writer, usize::from(byte)),
                Token::Match { len, distance } => {
                    put(&mut writer, match_symbol(len, distance));
                    let length = len - 3;
                    if length >= 15 {
                        let extra = length - 15;
                        if extra < 255 {
                            writer.write_byte(extra as u8);
                        } else {
                            writer.write_byte(255);
                            match u16::try_from(length) {
                                Ok(value) => value.to_le_bytes().iter().for_each(|&b| writer.write_byte(b)),
                                Err(_) => {
                                    [0, 0].iter().for_each(|&b| writer.write_byte(b));
                                    let value = u32::try_from(length).unwrap_or(u32::MAX);
                                    value.to_le_bytes().iter().for_each(|&b| writer.write_byte(b));
                                }
                            }
                        }
                    }
                    let bits = high_bit(distance);
                    writer.write_bits(bits as u8, (distance - (1 << bits)) as u32);
                }
            }
        }
        if last {
            put(&mut writer, EOF);
        }
        writer.finish();
        if last {
            return out;
        }
        block_start = block_end;
    }
}

/// Decompresses `input`, which must produce `expected` bytes.
pub(crate) fn decompress(input: &[u8], expected: usize) -> DecodeResult<Vec<u8>> {
    let err = |reason: &'static str| invalid("LZ77+Huffman", reason);
    // Past the end reads zeros: the last words of a stream are padding.
    let word = |pos: usize| -> u32 {
        u32::from(input.get(pos).copied().unwrap_or(0)) | u32::from(input.get(pos + 1).copied().unwrap_or(0)) << 8
    };
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0;
    let mut table = vec![0u16; 1 << TABLE_BITS];
    while out.len() < expected {
        let lengths_table = input
            .get(pos..pos + 256)
            .ok_or_else(|| err("truncated Huffman table"))?;
        let mut lengths = [0u8; SYMBOLS];
        for (i, byte) in lengths_table.iter().enumerate() {
            lengths[2 * i] = byte & 0x0F;
            lengths[2 * i + 1] = byte >> 4;
        }
        let mut entry = 0usize;
        for length in 1..=MAX_BITS {
            for (symbol, &symbol_length) in lengths.iter().enumerate() {
                if symbol_length == length {
                    let count = 1usize << (MAX_BITS - length);
                    let slots = table
                        .get_mut(entry..entry + count)
                        .ok_or_else(|| err("invalid Huffman table"))?;
                    slots.fill(symbol as u16);
                    entry += count;
                }
            }
        }
        if entry != table.len() {
            return Err(err("incomplete Huffman table"));
        }
        pos += 256;
        let mut bits = (word(pos) << 16) | word(pos + 2);
        pos += 4;
        let mut extra: i32 = 16;
        let block_end = out.len() + BLOCK;

        while out.len() < block_end && out.len() < expected {
            if pos > input.len() + 4 {
                return Err(err("truncated"));
            }
            let symbol = usize::from(table[(bits >> (32 - TABLE_BITS)) as usize]);
            let length = lengths[symbol];
            bits <<= length;
            extra -= i32::from(length);
            if extra < 0 {
                bits |= word(pos) << (-extra);
                extra += 16;
                pos += 2;
            }
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            if symbol == EOF && out.len() == expected {
                break;
            }
            let symbol = symbol - 256;
            let mut len = symbol % 16;
            let distance_bits = symbol / 16;
            if len == 15 {
                len = usize::from(*input.get(pos).ok_or_else(|| err("truncated"))?);
                pos += 1;
                if len == 255 {
                    len = word(pos) as usize;
                    pos += 2;
                    if len == 0 {
                        len = (word(pos) | word(pos + 2) << 16) as usize;
                        pos += 4;
                    }
                    // No match is longer than the output (and `len + 3` cannot overflow a 32-bit usize).
                    if pos > input.len() || len < 15 || len > expected {
                        return Err(err("invalid match length"));
                    }
                    len -= 15;
                }
                len += 15;
            }
            len += 3;
            let distance = if distance_bits == 0 {
                1
            } else {
                let value = (bits >> (32 - distance_bits)) as usize + (1 << distance_bits);
                bits <<= distance_bits;
                value
            };
            extra -= distance_bits as i32;
            if extra < 0 {
                bits |= word(pos) << (-extra);
                extra += 16;
                pos += 2;
            }
            copy_match(&mut out, distance, len, expected).map_err(err)?;
        }
    }
    Ok(out)
}
