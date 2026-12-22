//! The Tokio driver of the connector's [`Relay`].

use ironsql_connector::relay::{MessageFilter, Output, Relay, RelayOptions};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::Result;

const BUFFER_SIZE: usize = 16 * 1024;

/// Relays one client connection to the server at `host:port` (dialed here) through `filter`, until either side
/// closes. Returns the filter.
///
/// Set `TCP_NODELAY` on `client` if it is a TCP socket (it is set here on the connection to the server): messages are
/// written as they come, and Nagle's algorithm would hold small ones back.
pub async fn relay<S, F>(client: S, host: &str, port: u16, options: RelayOptions, filter: F) -> Result<F>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: MessageFilter,
{
    let upstream = TcpStream::connect((host, port)).await?;
    upstream.set_nodelay(true)?;
    relay_streams(client, upstream, options, filter).await
}

/// Relays between two streams the caller connected, such as a gateway's WebSocket from the client and its own
/// connection to the server: nothing is dialed. Ends when either side closes, or the filter disconnects; returns
/// the filter.
///
/// The relay terminates nothing: what the filter sees depends on the encryption the two ends negotiate (see
/// [`Relay`]). Once the traffic is opaque, the bytes are copied as they are.
///
/// Set `TCP_NODELAY` on both streams if they are TCP sockets, as for [`relay`].
///
/// Neither stream may be a TLS stream the caller runs: writes do not follow packet boundaries, and SQL Server reads
/// one TDS packet per TLS record. [`terminate_streams`](crate::terminate_streams) is for that.
pub async fn relay_streams<C, U, F>(mut client: C, mut upstream: U, options: RelayOptions, filter: F) -> Result<F>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    F: MessageFilter,
{
    let mut relay = Relay::new(filter, options);
    let mut from_client = vec![0u8; BUFFER_SIZE];
    let mut from_server = vec![0u8; BUFFER_SIZE];
    loop {
        // Reads are cancel safe: the branch that loses keeps nothing.
        let outputs = tokio::select! {
            read = client.read(&mut from_client) => match read? {
                0 => break,
                n => relay.from_client(&from_client[..n])?,
            },
            read = upstream.read(&mut from_server) => match read? {
                0 => break,
                n => relay.from_server(&from_server[..n])?,
            },
        };
        let mut opaque = false;
        for output in outputs {
            match output {
                Output::ToServer(bytes) => upstream.write_all(&bytes).await?,
                Output::ToClient(bytes) => client.write_all(&bytes).await?,
                Output::Opaque => {
                    tracing::debug!("the traffic is opaque from here on: copying bytes");
                    opaque = true;
                }
                Output::Close => {
                    client.flush().await?;
                    upstream.flush().await?;
                    let _ = client.shutdown().await;
                    let _ = upstream.shutdown().await;
                    return Ok(relay.into_filter());
                }
            }
        }
        client.flush().await?;
        upstream.flush().await?;
        if opaque {
            // Either side closing ends the copy, with or without an error (a reset after the TLS close).
            if let Err(error) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                tracing::debug!(%error, "opaque relay ended");
            }
            return Ok(relay.into_filter());
        }
    }
    let _ = client.shutdown().await;
    let _ = upstream.shutdown().await;
    Ok(relay.into_filter())
}
