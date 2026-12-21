//! The Tokio driver of the relay.

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::filter::Filter;
use crate::relay::{FrameReader, Output, Relay, RelayError};

/// Why a proxied connection ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProxyError {
    /// A stream failed.
    Io(std::io::Error),
    /// The relay, or the terminated session, failed.
    Protocol(String),
}

impl core::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O: {e}"),
            Self::Protocol(reason) => f.write_str(reason),
        }
    }
}

impl core::error::Error for ProxyError {}

impl From<std::io::Error> for ProxyError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<RelayError> for ProxyError {
    fn from(e: RelayError) -> Self {
        Self::Protocol(e.0)
    }
}

pub(crate) async fn write_frames<W: AsyncWrite + Unpin>(writer: &mut W, frames: Vec<Vec<u8>>) -> std::io::Result<()> {
    for frame in frames {
        let framed = ironsmb_pdu::transport_frame(&frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        writer.write_all(&framed).await?;
    }
    writer.flush().await
}

/// Relays one connection between two byte streams until either side closes it, or until the relay asks to
/// close both ([`Output::close`]); returns the relay, with its filter.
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
    let mut from_client = FrameReader::new();
    let mut from_server = FrameReader::new();
    let mut client_buf = vec![0u8; 64 * 1024];
    let mut server_buf = vec![0u8; 64 * 1024];

    let result = loop {
        // Both reads are cancel-safe: whatever one of them read is kept when the other completes first.
        let (client_side, read) = tokio::select! {
            read = client_read.read(&mut client_buf) => (true, read),
            read = server_read.read(&mut server_buf) => (false, read),
        };
        let n = match read {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e.into()),
        };
        let step = async {
            let (reader, bytes) = if client_side {
                (&mut from_client, &client_buf[..n])
            } else {
                (&mut from_server, &server_buf[..n])
            };
            reader.push(bytes);
            while let Some(frame) = reader.next_frame()? {
                let output: Output = if client_side {
                    relay.from_client(&frame)?
                } else {
                    relay.from_server(&frame)?
                };
                write_frames(&mut server_write, output.to_server).await?;
                write_frames(&mut client_write, output.to_client).await?;
                if output.close {
                    return Ok::<bool, ProxyError>(true);
                }
            }
            Ok(false)
        };
        match step.await {
            Ok(false) => {}
            Ok(true) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    let _ = client_write.shutdown().await;
    let _ = server_write.shutdown().await;
    result.map(|()| relay)
}
