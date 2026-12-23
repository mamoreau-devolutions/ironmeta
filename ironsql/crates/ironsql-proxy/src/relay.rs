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
    let ended = run(
        &mut client,
        &mut upstream,
        &mut relay,
        &mut from_client,
        &mut from_server,
    )
    .await;
    // What was written last still gets there, also when the other side failed.
    tokio::join!(ironsql_server::close(&mut client), ironsql_server::close(&mut upstream));
    ended.map(|()| relay.into_filter())
}

/// Relays until either side closes, or the filter disconnects.
async fn run<C, U, F>(
    client: &mut C,
    upstream: &mut U,
    relay: &mut Relay<F>,
    from_client: &mut [u8],
    from_server: &mut [u8],
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    F: MessageFilter,
{
    // A server that takes no more may have said why: that is still to be read.
    let mut refused: Option<std::io::Error> = None;
    // A client that takes no more may have left after a request, which is still to be read. Its own end comes then.
    let mut client_left = false;
    loop {
        // Reads are cancel safe: the branch that loses keeps nothing.
        let outputs = tokio::select! {
            read = client.read(from_client), if refused.is_none() => match read? {
                0 => return Ok(()),
                n => relay.from_client(&from_client[..n])?,
            },
            read = upstream.read(from_server) => match read {
                Ok(0) => return refused.map_or(Ok(()), |error| Err(error.into())),
                Err(error) => return Err(refused.unwrap_or(error).into()),
                Ok(n) => relay.from_server(&from_server[..n])?,
            },
        };
        let mut opaque = false;
        for output in outputs {
            match output {
                Output::ToServer(bytes) => {
                    if refused.is_none() {
                        refused = upstream.write_all(&bytes).await.err();
                    }
                }
                Output::ToClient(bytes) => client_left = client_left || client.write_all(&bytes).await.is_err(),
                Output::Opaque => {
                    tracing::debug!("the traffic is opaque from here on: copying bytes");
                    opaque = true;
                }
                // Closing flushes.
                Output::Close => return Ok(()),
            }
        }
        client_left = client_left || client.flush().await.is_err();
        if refused.is_none() {
            refused = upstream.flush().await.err();
        }
        if opaque {
            copy(client, upstream).await;
            return Ok(());
        }
    }
}

/// Copies both ways. The end of one way, with or without an error (a reset after the TLS close), leaves the other one to
/// get to its own: a server that takes no more may have said why, and a client that takes no more may have left after a
/// request.
async fn copy<C, U>(client: &mut C, upstream: &mut U)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let requests = async {
        if let Err(error) = tokio::io::copy(&mut client_read, &mut upstream_write).await {
            tracing::debug!(%error, "the requests ended");
        }
        let _ = upstream_write.shutdown().await;
    };
    let mut responses = core::pin::pin!(async {
        if let Err(error) = tokio::io::copy(&mut upstream_read, &mut client_write).await {
            tracing::debug!(%error, "the responses ended");
            // Fails at once if it is the server that failed.
            let _ = tokio::io::copy(&mut upstream_read, &mut tokio::io::sink()).await;
        }
    });
    tokio::select! {
        () = requests => responses.await,
        // The client has no more to wait for: `close` gives it the time to leave.
        () = &mut responses => {}
    }
}
