//! The Tokio driver of the relay.

use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::Notify;

use crate::ending::{Watched, while_moving};
use crate::filter::Filter;
use crate::relay::{FrameReader, Output, Relay, RelayError, RelayResult};

/// Why a proxied connection ended, other than by a side that left. That is no error however it does, a stream that fails
/// included: whether a read or a write finds out first, and how, is chance.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProxyError {
    /// The relay, or the terminated session, failed.
    Protocol(String),
}

impl core::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(reason) => f.write_str(reason),
        }
    }
}

impl core::error::Error for ProxyError {}

impl From<RelayError> for ProxyError {
    fn from(e: RelayError) -> Self {
        Self::Protocol(e.0)
    }
}

/// Reads what there is; 0 when the peer left (see [`ProxyError`]).
pub(crate) async fn read<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> usize {
    match reader.read(buf).await {
        Ok(n) => n,
        Err(error) => {
            tracing::debug!(%error, "the peer left");
            0
        }
    }
}

/// Reads what still comes, and drops it, until the peer closes the connection. A socket that is closed before everything
/// was read, or that gets something afterwards, resets the connection, and what was written last may not get there.
pub(crate) async fn drain<R: AsyncRead + Unpin>(reader: &mut R) {
    let mut buf = vec![0u8; 16 * 1024];
    while read(reader, &mut buf).await != 0 {}
}

/// Writes frames; `false` when the peer left (see [`ProxyError`]).
pub(crate) async fn write_frames<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frames: Vec<Vec<u8>>,
) -> Result<bool, ProxyError> {
    let mut framed = Vec::with_capacity(frames.len());
    for frame in frames {
        framed.push(ironsmb_pdu::transport_frame(&frame).map_err(|e| ProxyError::Protocol(e.to_string()))?);
    }
    let written = async {
        for frame in &framed {
            writer.write_all(frame).await?;
        }
        writer.flush().await
    };
    let written = written.await;
    if let Err(error) = &written {
        tracing::debug!(%error, "the peer left");
    }
    Ok(written.is_ok())
}

/// Relays one connection between two byte streams until either side leaves, or until the relay asks to
/// close both ([`Output::close`]); returns the relay, with its filter. Once one direction ends, the side it goes to is
/// told by the end of its stream, and may give its last answers, or read those, and close too: for thirty seconds at
/// most, five without anything.
///
/// `client` is what a gateway accepted (a TCP stream, or its WebSocket as a Tokio stream) and `server` the
/// connection it opened to the SMB server (port 445).
pub async fn relay_streams<C, S, F>(client: C, server: S, mut relay: Relay<F>) -> Result<Relay<F>, ProxyError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
    F: Filter,
{
    let moves = Arc::new(Notify::new());
    let (mut client_read, mut client_write) = tokio::io::split(Watched::new(client, &moves));
    let (mut server_read, mut server_write) = tokio::io::split(Watched::new(server, &moves));
    let shared = Mutex::new(&mut relay);
    let with_relay = |step: &dyn Fn(&mut Relay<F>) -> RelayResult<Output>| {
        step(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
    };
    // Each direction on its own: a side that does not read holds up nothing but what it is sent.
    let (first, ended) = (OnceLock::new(), Notify::new());
    let end = |result: Result<(), ProxyError>| {
        if first.set(result).is_ok() {
            ended.notify_one();
        }
    };
    // Once the server has nothing more to say, nobody waits for it to close the connection.
    let (has_client_left, is_over, over) = (AtomicBool::new(false), AtomicBool::new(false), Notify::new());
    let end_if_answered = || {
        let answered = shared.lock().unwrap_or_else(PoisonError::into_inner).is_answered();
        if answered && has_client_left.load(Ordering::Relaxed) {
            is_over.store(true, Ordering::Relaxed);
            over.notify_one();
        }
    };
    let requests = async {
        let step =
            |frame: &[u8]| with_relay(&|relay| relay.from_client(frame)).map(|output| (output.to_server, output.close));
        end(pump(&mut client_read, &mut server_write, step, None, || {}).await);
        has_client_left.store(true, Ordering::Relaxed);
        end_if_answered();
        let _ = server_write.shutdown().await;
        drain(&mut client_read).await;
    };
    let responses = async {
        let step =
            |frame: &[u8]| with_relay(&|relay| relay.from_server(frame)).map(|output| (output.to_client, output.close));
        end(pump(&mut server_read, &mut client_write, step, Some(&over), end_if_answered).await);
        let _ = client_write.shutdown().await;
        if !is_over.load(Ordering::Relaxed) {
            tokio::select! {
                () = drain(&mut server_read) => {}
                () = over.notified() => {}
            }
        }
    };
    {
        let mut both = pin!(async { tokio::join!(requests, responses) });
        let is_one_left = tokio::select! {
            _ = &mut both => false,
            () = ended.notified() => true,
        };
        if is_one_left {
            while_moving(&moves, both).await;
        }
    }
    first.into_inner().unwrap_or(Ok(())).map(|()| relay)
}

/// Forwards the frames of one direction, until its end, until `step` says to close, or until `over` is notified, which
/// leaves no frame half written. Calls `forwarded_some` after what it wrote.
async fn pump<R, W>(
    from: &mut R,
    to: &mut W,
    mut step: impl FnMut(&[u8]) -> RelayResult<(Vec<Vec<u8>>, bool)>,
    over: Option<&Notify>,
    forwarded_some: impl Fn(),
) -> Result<(), ProxyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut frames = FrameReader::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let is_over = async {
            match over {
                Some(over) => over.notified().await,
                None => std::future::pending().await,
            }
        };
        let n = tokio::select! {
            biased;
            () = is_over => 0,
            n = read(from, &mut buf) => n,
        };
        if n == 0 {
            return Ok(());
        }
        frames.push(&buf[..n]);
        while let Some(frame) = frames.next_frame()? {
            let (forwarded, close) = step(&frame)?;
            if !write_frames(to, forwarded).await? || close {
                return Ok(());
            }
            forwarded_some();
        }
    }
}
