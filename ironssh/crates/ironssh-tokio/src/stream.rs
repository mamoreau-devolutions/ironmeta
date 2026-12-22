//! `AsyncRead` / `AsyncWrite` over a channel.

use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::future::Future;
use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::oneshot;

use crate::driver::Command;
use crate::{Channel, ChannelEvent, TokioError, TokioResult};

type Pending = oneshot::Receiver<TokioResult<()>>;

fn io_error(e: TokioError) -> io::Error {
    match e {
        TokioError::Io(e) => e,
        e => io::Error::other(e),
    }
}

/// A channel as a byte stream: reads give its standard output, writes go to its standard input, and shutdown
/// sends EOF.
///
/// Standard error (extended data) is discarded, though still credited to the server's window; the exit status
/// is kept for [`exit_status`](Self::exit_status). Reads end (return 0 bytes) at the server's EOF, and fail if
/// the connection ends before it.
#[derive(Debug)]
pub struct ChannelStream {
    channel: Channel,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_done: bool,
    exit_status: Option<u32>,
    write: Option<Pending>,
    eof: Option<Pending>,
    eof_done: bool,
}

impl ChannelStream {
    pub(crate) fn new(channel: Channel) -> Self {
        Self {
            channel,
            read_buf: Vec::new(),
            read_pos: 0,
            read_done: false,
            exit_status: None,
            write: None,
            eof: None,
            eof_done: false,
        }
    }

    /// The command's exit status, once the server sent it (usually right after its EOF).
    pub fn exit_status(&self) -> Option<u32> {
        self.exit_status
    }

    /// Reads the remaining events up to the close of the channel and returns the exit status.
    pub async fn wait(mut self) -> TokioResult<Option<u32>> {
        while let Some(event) = self.channel.next_event().await {
            if let ChannelEvent::ExitStatus(status) = event {
                self.exit_status = Some(status);
            }
        }
        if self.channel.lost {
            return Err(TokioError::closed());
        }
        Ok(self.exit_status)
    }

    fn send(&self, command: impl FnOnce(oneshot::Sender<TokioResult<()>>) -> Command) -> io::Result<Pending> {
        let (reply, pending) = oneshot::channel();
        self.channel
            .commands
            .send(command(reply))
            .map_err(|_| io_error(TokioError::closed()))?;
        Ok(pending)
    }
}

fn poll_pending(slot: &mut Option<Pending>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let Some(pending) = slot else {
        return Poll::Ready(Ok(()));
    };
    let result = ready!(Pin::new(pending).poll(cx));
    *slot = None;
    Poll::Ready(match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(io_error(e)),
        Err(_) => Err(io_error(TokioError::closed())),
    })
}

impl AsyncRead for ChannelStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = (this.read_buf.len() - this.read_pos).min(buf.remaining());
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.read_done {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.channel.poll_event(cx)) {
                Some(ChannelEvent::Data(data)) => {
                    this.read_buf = data;
                    this.read_pos = 0;
                }
                Some(ChannelEvent::ExitStatus(status)) => this.exit_status = Some(status),
                None if this.channel.lost => return Poll::Ready(Err(io_error(TokioError::closed()))),
                Some(ChannelEvent::Eof | ChannelEvent::Closed) | None => this.read_done = true,
                Some(_) => {}
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // One write in flight at a time: it is acknowledged once the channel's queue is short enough.
        ready!(poll_pending(&mut this.write, cx))?;
        if this.eof_done || this.eof.is_some() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "EOF already sent")));
        }
        let id = this.channel.id;
        let data = buf.to_vec();
        this.write = Some(this.send(|reply| Command::Data { id, data, reply })?);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_pending(&mut self.get_mut().write, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(poll_pending(&mut this.write, cx))?;
        if this.eof_done {
            return Poll::Ready(Ok(()));
        }
        if this.eof.is_none() {
            let id = this.channel.id;
            this.eof = Some(this.send(|reply| Command::Eof { id, reply })?);
        }
        ready!(poll_pending(&mut this.eof, cx))?;
        this.eof_done = true;
        Poll::Ready(Ok(()))
    }
}

/// The time that a program on this side has to read the last output, once the server closed the channel.
const LINGER: std::time::Duration = std::time::Duration::from_secs(30);

/// Copies both ways between `local`, a connection on this side, and the stream of a channel, passing the end of each
/// direction on, until both are done.
///
/// `tokio::io::copy_bidirectional` ends with the first error, which is the failed write when the server closes its
/// channel while the program on this side still sends: the last output of the server would be lost.
pub(crate) async fn join<L, C>(local: &mut L, channel: &mut C) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (mut local_reader, mut local_writer) = tokio::io::split(local);
    let (mut channel_reader, mut channel_writer) = tokio::io::split(channel);
    let mut down = core::pin::pin!(async {
        tokio::io::copy(&mut channel_reader, &mut local_writer).await?;
        local_writer.shutdown().await
    });
    let mut up = Box::pin(async {
        tokio::io::copy(&mut local_reader, &mut channel_writer).await?;
        channel_writer.shutdown().await
    });
    let mut is_received = false;
    let sent = tokio::select! {
        received = &mut down => {
            received?;
            is_received = true;
            up.as_mut().await
        }
        sent = &mut up => sent,
    };
    drop(up);
    if sent.is_ok() {
        return if is_received { Ok(()) } else { down.await };
    }

    // The channel takes nothing any more. What still comes is read and dropped until the output is through, and for a
    // while after it: a socket closed with something unread, or sent something once closed, loses what the program has
    // not read yet. If it was the reading that failed, it fails again.
    let mut nowhere = tokio::io::sink();
    if !is_received {
        tokio::select! {
            received = &mut down => received?,
            dropped = tokio::io::copy(&mut local_reader, &mut nowhere) => {
                dropped?;
                return down.await;
            }
        }
    }
    let _ = tokio::time::timeout(LINGER, tokio::io::copy(&mut local_reader, &mut nowhere)).await;
    Ok(())
}
