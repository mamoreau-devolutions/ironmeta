//! Stub data marshaled and unmarshaled in pieces, for pipes that stream across PDUs.
//!
//! NDR aligns every value relative to the start of the stub (at most to 8 bytes). Both ends here only ever cut
//! the stub at multiples of 8, so that the pieces keep their alignment.

use crate::{DecodeError, DecodeResult, NdrDecode, NdrDecoder, NdrEncoder, NdrSyntax};

/// The largest alignment of NDR and NDR64.
const MAX_ALIGNMENT: usize = 8;
/// How much a [`StreamDecoder`] holds waiting for the end of a value: a forged count cannot make it buffer more.
const MAX_PENDING: usize = 64 * 1024 * 1024;

impl NdrEncoder {
    /// Takes what was written so far, up to a multiple of 8 bytes, and keeps the rest: what follows keeps its
    /// alignment relative to the start of the stub. Send what this returns as the stub data so far (with
    /// [`into_inner`](Self::into_inner) for the last piece).
    pub fn take_written(&mut self) -> Vec<u8> {
        self.take_prefix(MAX_ALIGNMENT)
    }
}

/// What [`StreamDecoder::read_pipe_chunk`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeRead<T> {
    /// No more elements yet: [`feed`](StreamDecoder::feed) more stub data.
    NeedMore,
    /// Elements of the pipe, never none: a chunk, or the part of one that is there.
    Chunk(Vec<T>),
    /// The empty chunk that ends the pipe.
    End,
}

/// Decodes stub data that arrives in pieces (the response fragments of a call): each value is decoded once all
/// its bytes are there.
#[derive(Debug, Clone)]
pub struct StreamDecoder {
    syntax: NdrSyntax,
    /// Stub data from a multiple of 8 bytes of the stub.
    buf: Vec<u8>,
    /// What of `buf` is decoded.
    pos: usize,
    /// The pipe chunk being decoded.
    chunk: Option<Chunk>,
}

#[derive(Debug, Clone, Copy)]
struct Chunk {
    count: usize,
    /// The elements not decoded yet.
    left: usize,
}

impl StreamDecoder {
    pub fn new(syntax: NdrSyntax) -> Self {
        Self {
            syntax,
            buf: Vec::new(),
            pos: 0,
            chunk: None,
        }
    }

    /// Adds the next piece of the stub.
    pub fn feed(&mut self, bytes: &[u8]) -> DecodeResult<()> {
        let consumed = self.pos - self.pos % MAX_ALIGNMENT;
        self.buf.drain(..consumed);
        self.pos -= consumed;
        if self.buf.len() - self.pos + bytes.len() > MAX_PENDING {
            return Err(DecodeError::invalid_field(
                "StreamDecoder",
                "stub",
                "a value larger than 64 MiB",
            ));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Decodes with `read` if the input holds all it needs, `None` otherwise (nothing is consumed then).
    pub fn try_read<T>(
        &mut self,
        read: impl FnOnce(&mut NdrDecoder<'_>) -> DecodeResult<T>,
    ) -> DecodeResult<Option<T>> {
        let mut d = NdrDecoder::new(self.syntax, &self.buf);
        d.read_bytes(self.pos)?;
        match read(&mut d) {
            Ok(value) => {
                self.pos = d.pos();
                Ok(Some(value))
            }
            Err(error) if error.is_incomplete() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Decodes a complete value (as [`NdrDecoder::read_value`]), if it is all there.
    pub fn read_value<T: NdrDecode>(&mut self) -> DecodeResult<Option<T>> {
        self.try_read(|d| d.read_value())
    }

    /// Decodes the next elements of a pipe of `T`: those that are there, without waiting for the end of their
    /// chunk, whose size is the sender's choice. Each is decoded once, however many pieces the chunk comes in.
    pub fn read_pipe_chunk<T: NdrDecode>(&mut self) -> DecodeResult<PipeRead<T>> {
        loop {
            match self.chunk {
                None => {
                    let Some(count) = self.try_read(|d| {
                        let count = d.read_chunk_count::<T>()?;
                        if count == 0 {
                            d.read_chunk_end(0)?;
                        }
                        Ok(count)
                    })?
                    else {
                        return Ok(PipeRead::NeedMore);
                    };
                    if count == 0 {
                        return Ok(PipeRead::End);
                    }
                    self.chunk = Some(Chunk { count, left: count });
                }
                Some(Chunk { count, left: 0 }) => {
                    if self.try_read(|d| d.read_chunk_end(count))?.is_none() {
                        return Ok(PipeRead::NeedMore);
                    }
                    self.chunk = None;
                }
                Some(Chunk { count, left }) => {
                    let mut d = NdrDecoder::new(self.syntax, &self.buf);
                    d.read_bytes(self.pos)?;
                    let mut items = Vec::new();
                    // An element takes a byte at least.
                    for _ in 0..left.min(self.buf.len() - self.pos) {
                        match d.read_chunk_item::<T>() {
                            Ok(item) => items.push(item),
                            Err(error) if error.is_incomplete() => break,
                            Err(error) => return Err(error),
                        }
                        self.pos = d.pos();
                    }
                    if items.is_empty() {
                        return Ok(PipeRead::NeedMore);
                    }
                    self.chunk = Some(Chunk {
                        count,
                        left: left - items.len(),
                    });
                    return Ok(PipeRead::Chunk(items));
                }
            }
        }
    }

    /// The stub data received and not decoded yet.
    pub fn remaining(&self) -> &[u8] {
        &self.buf[self.pos..]
    }
}
