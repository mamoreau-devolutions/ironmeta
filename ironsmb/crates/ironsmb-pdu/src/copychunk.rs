//! The copy of data between two files by the server: `FSCTL_SRV_REQUEST_RESUME_KEY`, `FSCTL_SRV_COPYCHUNK` and
//! `FSCTL_SRV_COPYCHUNK_WRITE` ([MS-SMB2] 2.2.31.1, 2.2.32.1, 2.2.32.3).

use ironsmb_core::{DecodeResult, ReadCursor, WriteBuf};

/// What names the source of a copy: an open file of the same session.
pub type ResumeKey = [u8; 24];

/// The size of a SRV_REQUEST_RESUME_KEY response: the key, and an empty context.
pub const RESUME_KEY_RESPONSE_SIZE: usize = 32;

/// The output of `FSCTL_SRV_REQUEST_RESUME_KEY`.
pub fn encode_resume_key(key: &ResumeKey) -> Vec<u8> {
    let mut output = key.to_vec();
    // ContextLength and Context: none.
    output.resize(RESUME_KEY_RESPONSE_SIZE, 0);
    output
}

/// The key in the output of `FSCTL_SRV_REQUEST_RESUME_KEY`.
pub fn decode_resume_key(output: &[u8]) -> DecodeResult<ResumeKey> {
    ReadCursor::new(output).read_array()
}

/// A range to copy (SRV_COPYCHUNK).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CopyChunk {
    pub source_offset: u64,
    /// `u64::MAX` for the end of the file.
    pub target_offset: u64,
    pub length: u32,
}

/// The input of `FSCTL_SRV_COPYCHUNK` (SRV_COPYCHUNK_COPY), sent on the target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CopyChunkRequest {
    pub source_key: ResumeKey,
    pub chunks: Vec<CopyChunk>,
}

impl CopyChunkRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_slice(&self.source_key);
        dst.write_u32(self.chunks.len() as u32);
        dst.write_u32(0);
        for chunk in &self.chunks {
            dst.write_u64(chunk.source_offset);
            dst.write_u64(chunk.target_offset);
            dst.write_u32(chunk.length);
            dst.write_u32(0);
        }
        dst.into_inner()
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let source_key = src.read_array()?;
        let count = src.read_u32()?;
        src.advance(4)?;
        // Nothing is reserved for a count that the input may not hold.
        let mut chunks = Vec::new();
        for _ in 0..count {
            let chunk = CopyChunk {
                source_offset: src.read_u64()?,
                target_offset: src.read_u64()?,
                length: src.read_u32()?,
            };
            src.advance(4)?;
            chunks.push(chunk);
        }
        Ok(Self { source_key, chunks })
    }
}

/// The output of `FSCTL_SRV_COPYCHUNK` (SRV_COPYCHUNK_RESPONSE): what was copied, or, with
/// `STATUS_INVALID_PARAMETER`, [the limits](CopyLimits) of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CopyChunkResponse {
    pub chunks_written: u32,
    /// Bytes written of the chunk that failed.
    pub chunk_bytes_written: u32,
    pub total_bytes_written: u32,
}

impl CopyChunkResponse {
    pub const SIZE: usize = 12;

    pub fn encode(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_u32(self.chunks_written);
        dst.write_u32(self.chunk_bytes_written);
        dst.write_u32(self.total_bytes_written);
        dst.into_inner()
    }

    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            chunks_written: src.read_u32()?,
            chunk_bytes_written: src.read_u32()?,
            total_bytes_written: src.read_u32()?,
        })
    }
}

/// The most that a server copies for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyLimits {
    pub chunks: u32,
    pub chunk_size: u32,
    /// The bytes of all chunks together.
    pub total: u32,
}

impl Default for CopyLimits {
    /// Those of [MS-SMB2] 3.3.3: 256 chunks of 1 MiB, 16 MiB together.
    fn default() -> Self {
        Self {
            chunks: 256,
            chunk_size: 1 << 20,
            total: 16 << 20,
        }
    }
}

impl From<CopyLimits> for CopyChunkResponse {
    fn from(limits: CopyLimits) -> Self {
        Self {
            chunks_written: limits.chunks,
            chunk_bytes_written: limits.chunk_size,
            total_bytes_written: limits.total,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_requests_and_answers() {
        let request = CopyChunkRequest {
            source_key: [7; 24],
            chunks: vec![
                CopyChunk {
                    source_offset: 1,
                    target_offset: 2,
                    length: 3,
                },
                CopyChunk {
                    source_offset: 1 << 40,
                    target_offset: u64::MAX,
                    length: 1 << 20,
                },
            ],
        };
        let bytes = request.encode();
        assert_eq!(bytes.len(), 32 + 2 * 24);
        assert_eq!(bytes[24..32], [2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            bytes[32..56],
            [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(CopyChunkRequest::decode(&mut ReadCursor::new(&bytes)).unwrap(), request);
        CopyChunkRequest::decode(&mut ReadCursor::new(&bytes[..bytes.len() - 1])).unwrap_err();
        let mut many = bytes;
        many[24..28].fill(0xFF);
        CopyChunkRequest::decode(&mut ReadCursor::new(&many)).unwrap_err();

        let answer = CopyChunkResponse::from(CopyLimits::default());
        assert_eq!(answer.encode(), [0, 1, 0, 0, 0, 0, 16, 0, 0, 0, 0, 1]);
        assert_eq!(
            CopyChunkResponse::decode(&mut ReadCursor::new(&answer.encode())).unwrap(),
            answer
        );

        let key = encode_resume_key(&[9; 24]);
        assert_eq!(key.len(), 32);
        assert_eq!(decode_resume_key(&key).unwrap(), [9; 24]);
        decode_resume_key(&key[..23]).unwrap_err();
    }
}
