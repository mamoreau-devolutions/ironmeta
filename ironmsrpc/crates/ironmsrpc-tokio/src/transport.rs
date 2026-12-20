//! Transports: they carry whole PDUs.

use core::future::Future;

use ironmsrpc_pdu::{HEADER_SIZE, frame_len};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::{Error, Result};

/// A connection-oriented RPC transport.
pub trait Transport: Send {
    /// Sends one PDU.
    fn send(&mut self, pdu: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Receives one PDU.
    fn receive(&mut self) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// Checks a PDU's `frag_length`.
fn checked_len(header: &[u8]) -> Result<usize> {
    let len = frame_len(header).ok_or_else(|| Error::protocol("PDU header truncated"))?;
    if len < HEADER_SIZE {
        return Err(Error::protocol("frag_length shorter than the PDU header"));
    }
    Ok(len)
}

/// `ncacn_ip_tcp`, or any byte stream: PDUs are delimited by their `frag_length`.
#[derive(Debug)]
pub struct StreamTransport<S> {
    stream: S,
}

/// The TCP transport.
pub type TcpTransport = StreamTransport<TcpStream>;

impl<S> StreamTransport<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl TcpTransport {
    /// Connects to `host:port`.
    pub async fn connect(host: &str, port: u16) -> Result<Self> {
        let stream = TcpStream::connect((host, port)).await?;
        stream.set_nodelay(true)?;
        Ok(Self::new(stream))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Transport for StreamTransport<S> {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        self.stream.write_all(pdu).await?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<Vec<u8>> {
        let mut pdu = vec![0; HEADER_SIZE];
        match self.stream.read_exact(&mut pdu).await {
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(Error::Closed),
            result => result?,
        };
        let len = checked_len(&pdu)?;
        pdu.resize(len, 0);
        self.stream.read_exact(&mut pdu[HEADER_SIZE..]).await?;
        Ok(pdu)
    }
}

/// `ncacn_np`: an SMB named pipe, such as `lsarpc` or `srvsvc` on the `IPC$` share.
#[cfg(feature = "smb")]
#[derive(Debug)]
pub struct PipeTransport {
    pipe: ironsmb_tokio::File,
    buffer: Vec<u8>,
}

#[cfg(feature = "smb")]
impl PipeTransport {
    /// Size of one read: larger than any fragment.
    const READ_SIZE: u32 = 0x1_0000;

    pub fn new(pipe: ironsmb_tokio::File) -> Self {
        Self {
            pipe,
            buffer: Vec::new(),
        }
    }

    /// Opens `pipe` (such as `lsarpc`, without `\PIPE\`) on a tree connected to `IPC$`.
    pub async fn open(ipc: &ironsmb_tokio::Tree, pipe: &str) -> Result<Self> {
        let options = ironsmb_tokio::OpenOptions::new().read(true).write(true);
        Ok(Self::new(ipc.open(pipe, &options).await?))
    }

    /// Closes the pipe.
    pub async fn close(self) -> Result<()> {
        Ok(self.pipe.close().await?)
    }
}

#[cfg(feature = "smb")]
impl Transport for PipeTransport {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        self.pipe.write_all_at(0, pdu).await?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.buffer.len() >= HEADER_SIZE {
                let len = checked_len(&self.buffer)?;
                if self.buffer.len() >= len {
                    return Ok(self.buffer.drain(..len).collect());
                }
            }
            let more = self.pipe.read_at(0, Self::READ_SIZE).await?;
            if more.is_empty() {
                return Err(Error::Closed);
            }
            self.buffer.extend_from_slice(&more);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn pdu(len: u16, fill: u8) -> Vec<u8> {
        let mut pdu = vec![fill; usize::from(len)];
        pdu[..4].copy_from_slice(&[5, 0, 0, 3]);
        pdu[4..8].copy_from_slice(&[0x10, 0, 0, 0]);
        pdu[8..10].copy_from_slice(&len.to_le_bytes());
        pdu
    }

    #[tokio::test]
    async fn stream_framing() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut transport = StreamTransport::new(client);
        let (a, b) = (pdu(24, 0xAA), pdu(40, 0xBB));
        let mut bytes = a.clone();
        bytes.extend_from_slice(&b);
        // Two PDUs, written in pieces that do not match them.
        let writer = tokio::spawn(async move {
            for chunk in bytes.chunks(7) {
                server.write_all(chunk).await.unwrap();
            }
            server
        });
        assert_eq!(transport.receive().await.unwrap(), a);
        assert_eq!(transport.receive().await.unwrap(), b);
        drop(writer.await.unwrap());
        assert!(matches!(transport.receive().await, Err(Error::Closed)));
    }

    #[tokio::test]
    async fn short_frag_length() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut transport = StreamTransport::new(client);
        let mut bad = pdu(16, 0);
        bad[8..10].copy_from_slice(&8u16.to_le_bytes());
        server.write_all(&bad).await.unwrap();
        assert!(matches!(transport.receive().await, Err(Error::Protocol(_))));
    }
}
