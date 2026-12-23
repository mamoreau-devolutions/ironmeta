//! The Tokio driver of the relay.

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::Notify;

use crate::filter::Filter;
use crate::relay::{FrameReader, Output, Relay, RelayError, RelayResult};

/// How long the end of a connection waits for the sides, once one left: to answer, to read, and to close.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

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
/// told by the end of its stream, and has five seconds to give its last answers, or to read those, and to close too.
///
/// `client` is what a gateway accepted (a TCP stream, or its WebSocket as a Tokio stream) and `server` the
/// connection it opened to the SMB server (port 445).
pub async fn relay_streams<C, S, F>(client: C, server: S, mut relay: Relay<F>) -> Result<Relay<F>, ProxyError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
    F: Filter,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = tokio::io::split(server);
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
    let requests = async {
        let step =
            |frame: &[u8]| with_relay(&|relay| relay.from_client(frame)).map(|output| (output.to_server, output.close));
        end(pump(&mut client_read, &mut server_write, step).await);
        let _ = server_write.shutdown().await;
        drain(&mut client_read).await;
    };
    let responses = async {
        let step =
            |frame: &[u8]| with_relay(&|relay| relay.from_server(frame)).map(|output| (output.to_client, output.close));
        end(pump(&mut server_read, &mut client_write, step).await);
        let _ = client_write.shutdown().await;
        drain(&mut server_read).await;
    };
    tokio::select! {
        _ = async { tokio::join!(requests, responses) } => {}
        () = async {
            ended.notified().await;
            tokio::time::sleep(SHUTDOWN_TIMEOUT).await;
        } => {}
    }
    first.into_inner().unwrap_or(Ok(())).map(|()| relay)
}

/// Forwards the frames of one direction, until its end or until `step` says to close.
async fn pump<R, W>(
    from: &mut R,
    to: &mut W,
    mut step: impl FnMut(&[u8]) -> RelayResult<(Vec<Vec<u8>>, bool)>,
) -> Result<(), ProxyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut frames = FrameReader::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = read(from, &mut buf).await;
        if n == 0 {
            return Ok(());
        }
        frames.push(&buf[..n]);
        while let Some(frame) = frames.next_frame()? {
            let (forwarded, close) = step(&frame)?;
            if !write_frames(to, forwarded).await? || close {
                return Ok(());
            }
        }
    }
}
