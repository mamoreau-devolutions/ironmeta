//! Packets over TCP and TLS ([RFC 6613]).
//!
//! [RFC 6613]: https://www.rfc-editor.org/rfc/rfc6613

use std::io;

use ironradius_core::packet_len;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite};

pub(crate) trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// The next packet; `None` when the peer closed the connection between two.
pub(crate) async fn read_packet(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut packet = vec![0; 4];
    if stream.read(&mut packet[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut packet[1..]).await?;
    let len = packet_len(&packet)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .ok_or(io::ErrorKind::InvalidData)?;
    packet.resize(len, 0);
    stream.read_exact(&mut packet[4..]).await?;
    Ok(Some(packet))
}
