//! The copy of a file by the server, without the data coming through the client ([MS-SMB2] 3.2.4.19).

use ironsmb_pdu::copychunk::{
    CopyChunk, CopyChunkRequest, CopyChunkResponse, CopyLimits, RESUME_KEY_RESPONSE_SIZE, ResumeKey, decode_resume_key,
};
use ironsmb_pdu::{Command, IoctlResponse, NtStatus, ReadCursor, ResponseBody};

use crate::{ConnectorError, ConnectorResult};

/// The requests of a copy, one after the other, within the limits of the server.
#[derive(Debug, Clone)]
pub struct ServerCopy {
    source_key: ResumeKey,
    size: u64,
    copied: u64,
    limits: CopyLimits,
    /// What the last request asks for.
    asked: u64,
}

impl ServerCopy {
    /// The most output to ask `FSCTL_SRV_REQUEST_RESUME_KEY` for.
    pub const KEY_OUTPUT: u32 = RESUME_KEY_RESPONSE_SIZE as u32;

    /// The most output to ask `FSCTL_SRV_COPYCHUNK` for.
    pub const COPY_OUTPUT: u32 = CopyChunkResponse::SIZE as u32;

    /// Copies the first `size` bytes of the file for which the server answered `FSCTL_SRV_REQUEST_RESUME_KEY` with
    /// `key_output`.
    pub fn new(key_output: &[u8], size: u64) -> ConnectorResult<Self> {
        Ok(Self {
            source_key: decode_resume_key(key_output).map_err(ConnectorError::Decode)?,
            size,
            copied: 0,
            // What every server takes; Windows, whose number of chunks is higher, takes no more in all.
            limits: CopyLimits {
                chunks: 16,
                ..CopyLimits::default()
            },
            asked: 0,
        })
    }

    /// The bytes copied so far.
    pub fn copied(&self) -> u64 {
        self.copied
    }

    /// The input of the next `FSCTL_SRV_COPYCHUNK`; `None` when everything is copied.
    pub fn request(&mut self) -> Option<Vec<u8>> {
        let mut chunks = Vec::new();
        self.asked = 0;
        for _ in 0..self.limits.chunks {
            let offset = self.copied + self.asked;
            let length = (self.size - offset)
                .min(u64::from(self.limits.total) - self.asked)
                .min(u64::from(self.limits.chunk_size)) as u32;
            if length == 0 {
                break;
            }
            chunks.push(CopyChunk {
                source_offset: offset,
                target_offset: offset,
                length,
            });
            self.asked += u64::from(length);
        }
        (!chunks.is_empty()).then(|| {
            CopyChunkRequest {
                source_key: self.source_key,
                chunks,
            }
            .encode()
        })
    }

    /// Takes the answer to the last request. When the server refused it for its limits, the next one keeps to them.
    pub fn answer(&mut self, status: NtStatus, body: &ResponseBody) -> ConnectorResult<()> {
        let output = match body {
            ResponseBody::Ioctl(IoctlResponse { output, .. }) => Some(output),
            _ => None,
        };
        if status == NtStatus::SUCCESS {
            let output = output.ok_or_else(|| ConnectorError::protocol("unexpected IOCTL response"))?;
            let answer = CopyChunkResponse::decode(&mut ReadCursor::new(output)).map_err(ConnectorError::Decode)?;
            let written = u64::from(answer.total_bytes_written);
            if written != self.asked {
                return Err(ConnectorError::protocol(format!(
                    "a server-side copy of {} bytes wrote {written}",
                    self.asked
                )));
            }
            self.copied += written;
            return Ok(());
        }
        if status == NtStatus::INVALID_PARAMETER
            && let Some(answer) = output.and_then(|output| CopyChunkResponse::decode(&mut ReadCursor::new(output)).ok())
        {
            let limits = CopyLimits {
                chunks: self.limits.chunks.min(answer.chunks_written),
                chunk_size: self.limits.chunk_size.min(answer.chunk_bytes_written),
                total: self.limits.total.min(answer.total_bytes_written),
            };
            // Within the limits already, the server means something else. Each refusal lowers one, so they end.
            if limits != self.limits && limits.chunks > 0 && limits.chunk_size > 0 && limits.total > 0 {
                self.limits = limits;
                return Ok(());
            }
        }
        Err(ConnectorError::Status {
            command: Command::Ioctl,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(chunks: u32, chunk: u32, total: u32) -> ResponseBody {
        ResponseBody::Ioctl(IoctlResponse {
            output: CopyChunkResponse {
                chunks_written: chunks,
                chunk_bytes_written: chunk,
                total_bytes_written: total,
            }
            .encode(),
            ..IoctlResponse::default()
        })
    }

    fn chunks(input: &[u8]) -> Vec<(u64, u32)> {
        let request = CopyChunkRequest::decode(&mut ReadCursor::new(input)).unwrap();
        assert_eq!(request.source_key, [5; 24]);
        request
            .chunks
            .iter()
            .map(|c| {
                assert_eq!(c.source_offset, c.target_offset);
                (c.source_offset, c.length)
            })
            .collect()
    }

    #[test]
    fn a_copy_keeps_to_the_limits() {
        const MIB: u32 = 1 << 20;
        let size = u64::from(16 * MIB) + 5;
        let mut copy = ServerCopy::new(&[5; 32], size).unwrap();
        let first = chunks(&copy.request().unwrap());
        assert_eq!((first.len(), first[15]), (16, (u64::from(15 * MIB), MIB)));
        copy.answer(NtStatus::SUCCESS, &answer(16, 0, 16 * MIB)).unwrap();
        assert_eq!(chunks(&copy.request().unwrap()), [(u64::from(16 * MIB), 5)]);
        copy.answer(NtStatus::SUCCESS, &answer(1, 0, 5)).unwrap();
        assert_eq!((copy.copied(), copy.request()), (size, None));

        let mut copy = ServerCopy::new(&[5; 24], 10_001).unwrap();
        copy.request().unwrap();
        copy.answer(NtStatus::INVALID_PARAMETER, &answer(3, 1000, 2500))
            .unwrap();
        assert_eq!(chunks(&copy.request().unwrap()), [(0, 1000), (1000, 1000), (2000, 500)]);
        // Refused again within them.
        let error = copy
            .answer(NtStatus::INVALID_PARAMETER, &answer(3, 1000, 2500))
            .unwrap_err();
        assert_eq!(error.status(), Some(NtStatus::INVALID_PARAMETER));
        copy.answer(NtStatus::INVALID_PARAMETER, &answer(0, 1, 1)).unwrap_err();
        copy.answer(NtStatus::SUCCESS, &answer(3, 0, 2499)).unwrap_err();
        assert_eq!(copy.copied(), 0);

        assert_eq!(ServerCopy::new(&[5; 32], 0).unwrap().request(), None);
        ServerCopy::new(&[5; 23], 1).unwrap_err();
    }
}
