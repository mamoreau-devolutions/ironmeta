//! Direct TCP framing ([MS-SMB2] 2.1): a 4-byte header with a 24-bit big-endian length.

use std::io::{self, IoSlice};

use ironsmb_pdu::{MAX_TRANSPORT_FRAME, transport_frame_len};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// How much of a payload is copied behind its header, for a stream that does not take both at once.
const COALESCED: usize = 16 * 1024;

/// Reads one frame and returns its payload. `Ok(None)` at a clean end of stream.
pub(crate) async fn read_frame<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = transport_frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Writes one frame. Its header never goes alone, which would cost a packet, and with Nagle's algorithm a round trip.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_TRANSPORT_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SMB frame larger than 16 MiB",
        ));
    }
    let header = (payload.len() as u32).to_be_bytes();
    if writer.is_write_vectored() {
        let mut slices = [IoSlice::new(&header), IoSlice::new(payload)];
        let mut rest = &mut slices[..];
        while !rest.is_empty() {
            let written = writer.write_vectored(rest).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut rest, written);
        }
    } else {
        let (start, rest) = payload.split_at(payload.len().min(COALESCED));
        writer.write_all(&[&header, start].concat()).await?;
        writer.write_all(rest).await?;
    }
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use core::pin::Pin;
    use core::task::{Context, Poll};

    use super::*;

    /// Takes at most `most` bytes at a time, from several slices when it `is_vectored`.
    struct Taking {
        most: usize,
        is_vectored: bool,
        writes: Vec<usize>,
        taken: Vec<u8>,
    }

    impl AsyncWrite for Taking {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            slices: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let before = self.taken.len();
            for slice in slices {
                let room = self.most - (self.taken.len() - before);
                self.taken.extend_from_slice(&slice[..slice.len().min(room)]);
            }
            let written = self.taken.len() - before;
            self.writes.push(written);
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            self.is_vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Writes a frame of `len` bytes, which has to arrive whole; returns the size of each write.
    async fn writes(len: usize, most: usize, is_vectored: bool) -> Vec<usize> {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut stream = Taking {
            most,
            is_vectored,
            writes: Vec::new(),
            taken: Vec::new(),
        };
        write_frame(&mut stream, &payload).await.unwrap();
        assert_eq!(stream.taken[..4], (len as u32).to_be_bytes());
        assert!(
            stream.taken[4..] == payload,
            "{len} bytes, {most} at a time, {is_vectored}"
        );
        stream.writes
    }

    #[tokio::test]
    async fn the_header_goes_with_the_payload() {
        const LARGE: usize = 1024 * 1024;
        for len in [0, 1, 100, COALESCED, LARGE] {
            assert_eq!(writes(len, usize::MAX, true).await, [4 + len]);
        }
        // Without slices only the start of a large payload is copied, and the rest goes as it is.
        for len in [0, 1, 100, COALESCED] {
            assert_eq!(writes(len, usize::MAX, false).await, [4 + len]);
        }
        assert_eq!(
            writes(LARGE, usize::MAX, false).await,
            [4 + COALESCED, LARGE - COALESCED]
        );
    }

    /// A write may end inside the header, at its end or anywhere in the payload.
    #[tokio::test]
    async fn a_stream_may_take_a_few_bytes_at_a_time() {
        for is_vectored in [true, false] {
            for most in [1, 2, 3, 4, 5, 7, 1000] {
                for len in [0, 1, 100, COALESCED + 10] {
                    let writes = writes(len, most, is_vectored).await;
                    assert!(writes.len() >= (4 + len).div_ceil(most));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_stream_that_takes_nothing_fails() {
        for is_vectored in [true, false] {
            let mut stream = Taking {
                most: 0,
                is_vectored,
                writes: Vec::new(),
                taken: Vec::new(),
            };
            let error = write_frame(&mut stream, b"frame").await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        }
    }
}
