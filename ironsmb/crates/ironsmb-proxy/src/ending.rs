//! How long the end of a connection may take: as long as something moves, so that a peer that is only slow loses
//! nothing, though not for ever.

use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// How long nothing may move.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long it may take whatever moves.
const LONGEST: Duration = Duration::from_secs(30);

/// Runs `work` as long as `moves` is notified; `None` when it took too long.
pub(crate) async fn while_moving<T>(moves: &Notify, work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    let mut longest = pin!(tokio::time::sleep(LONGEST));
    loop {
        tokio::select! {
            biased;
            result = &mut work => return Some(result),
            () = &mut longest => return None,
            () = moves.notified() => {}
            () = tokio::time::sleep(PATIENCE) => return None,
        }
    }
}

/// A stream that notifies `moves` whenever the peer sends or takes something.
pub(crate) struct Watched<S> {
    stream: S,
    moves: Arc<Notify>,
}

impl<S> Watched<S> {
    pub(crate) fn new(stream: S, moves: &Arc<Notify>) -> Self {
        Self {
            stream,
            moves: Arc::clone(moves),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.moves.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.moves.notify_one();
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
