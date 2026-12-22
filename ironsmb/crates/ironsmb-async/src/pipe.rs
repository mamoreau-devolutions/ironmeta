//! Named pipes on `IPC$`: the transport of DCE/RPC `ncacn_np` ([MS-SMB2] 3.2.4.20.1, [MS-FSCC] 2.3.30).

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use futures_util::io::{AsyncRead, AsyncWrite};
use ironsmb_pdu::fscc::fsctl;

use crate::file::{File, ReadResult};
use crate::{Error, Result};

/// The longest message read to its end: a server must not fill the memory of its client.
const MAX_MESSAGE: usize = 64 * 1024 * 1024;

/// An open named pipe.
///
/// [`Pipe::transact`] writes a message and reads the reply in one round trip (`FSCTL_PIPE_TRANSCEIVE`), which is
/// what DCE/RPC clients do for each call; [`Pipe::write`] and [`Pipe::read`] are the plain operations. The pipe
/// is also a byte stream (`futures` [`AsyncRead`] + [`AsyncWrite`]): each write is one WRITE request, whose end only
/// a flush (or the next write) waits for, and reads return what one READ request brought, across message boundaries.
pub struct Pipe {
    file: Arc<File>,
    read_buffer: Vec<u8>,
    read_position: usize,
    read_future: Option<BoxFuture<'static, Result<ReadResult>>>,
    write_future: Option<BoxFuture<'static, Result<()>>>,
    close_future: Option<BoxFuture<'static, Result<()>>>,
}

impl core::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pipe")
            .field("file_id", &self.file.file_id())
            .field("buffered", &(self.read_buffer.len() - self.read_position))
            .finish_non_exhaustive()
    }
}

fn io_error(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        Error::Closed(reason) => io::Error::new(io::ErrorKind::BrokenPipe, reason),
        other => io::Error::other(other),
    }
}

/// Writes all of `data` to a pipe, in order.
async fn write_all(file: &File, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let n = file.write_at(0, data).await?;
        if n == 0 {
            return Err(Error::protocol("the server wrote zero bytes to the pipe"));
        }
        data = data.get(n..).unwrap_or_default();
    }
    Ok(())
}

impl Pipe {
    pub(crate) fn new(file: File) -> Self {
        Self {
            file: Arc::new(file),
            read_buffer: Vec::new(),
            read_position: 0,
            read_future: None,
            write_future: None,
            close_future: None,
        }
    }

    /// The pipe's handle.
    pub fn file(&self) -> &File {
        &self.file
    }

    fn max_transact(&self) -> u32 {
        self.file.tree().session().client().limits().max_transact
    }

    /// Writes `input` as one message and reads the whole reply (`FSCTL_PIPE_TRANSCEIVE`; a reply larger than
    /// the negotiated transact size is read to its end).
    pub async fn transact(&self, input: &[u8]) -> Result<Vec<u8>> {
        let first = self
            .file
            .ioctl(fsctl::PIPE_TRANSCEIVE, input.to_vec(), self.max_transact())
            .await?;
        if first.more {
            self.rest_of_message(first.data).await
        } else {
            Ok(first.data)
        }
    }

    /// Writes `data` (at most the negotiated write size); returns the bytes written.
    pub async fn write(&self, data: &[u8]) -> Result<usize> {
        self.file.write_at(0, data).await
    }

    /// Writes all of `data`, in order.
    pub async fn write_all(&self, data: &[u8]) -> Result<()> {
        write_all(&self.file, data).await
    }

    /// Reads what the pipe has, up to `max` bytes (waiting for data to arrive); empty once the other end
    /// closed the pipe.
    pub async fn read(&self, max: u32) -> Result<Vec<u8>> {
        Ok(self.file.read_raw(0, max).await?.data)
    }

    /// Reads one whole message of a message-mode pipe.
    pub async fn read_message(&self) -> Result<Vec<u8>> {
        self.rest_of_message(Vec::new()).await
    }

    /// Reads a message to its end, after its beginning `message`.
    async fn rest_of_message(&self, mut message: Vec<u8>) -> Result<Vec<u8>> {
        loop {
            let next = self.file.read_raw(0, self.max_transact()).await?;
            message.extend_from_slice(&next.data);
            if !next.more {
                return Ok(message);
            }
            // The server says when a message ends: it could never do.
            if next.data.is_empty() || message.len() > MAX_MESSAGE {
                return Err(Error::protocol("a pipe message without an end"));
            }
        }
    }

    /// Closes the pipe.
    pub async fn close(self) -> Result<()> {
        self.file.close_shared().await
    }
}

impl AsyncRead for Pipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.read_position == this.read_buffer.len() {
            let file = Arc::clone(&this.file);
            let size = this.max_transact();
            let future = this
                .read_future
                .get_or_insert_with(|| Box::pin(async move { file.read_raw(0, size).await }));
            let result = ready!(future.as_mut().poll(cx));
            this.read_future = None;
            let read = result.map_err(io_error)?;
            if read.data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            this.read_buffer = read.data;
            this.read_position = 0;
        }
        let available = this.read_buffer.get(this.read_position..).unwrap_or_default();
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        this.read_position += n;
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // The data is taken at once and sent behind the caller's back, whose next call may bring other data. The
        // next write, or a flush, waits for it and has its error.
        ready!(self.as_mut().poll_flush(cx))?;
        let len = buf
            .len()
            .min(self.file.tree().session().client().limits().max_write as usize);
        let Some(data) = buf.get(..len).filter(|data| !data.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let (file, data) = (Arc::clone(&self.file), data.to_vec());
        self.write_future = Some(Box::pin(async move { write_all(&file, &data).await }));
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(len)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(future) = self.write_future.as_mut() {
            let result = ready!(future.as_mut().poll(cx));
            self.write_future = None;
            result.map_err(io_error)?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let file = Arc::clone(&self.file);
        let future = self
            .close_future
            .get_or_insert_with(|| Box::pin(async move { file.close_shared().await }));
        let result = ready!(future.as_mut().poll(cx));
        Poll::Ready(result.map_err(io_error))
    }
}
