//! The server side of `ncacn_http` ([MS-RPCH]): what an RPC server, or a proxy accepting RPC over HTTP from its
//! clients, does on its `ncacn_http` endpoint.
//!
//! - [`HttpChannels`]: RPC over HTTP v2. A client (or an RPC proxy) opens two connections, an OUT channel (CONN/A2)
//!   and an IN channel (CONN/B2); each is offered as it is accepted, and the second of a pair yields an
//!   [`HttpServerTransport`] after CONN/C1 and CONN/B3.
//! - [`accept_v1`]: RPC over HTTP v1, plain RPC after the legacy server response.
//!
//! The server does not enforce the client's receive window on the OUT channel (the client acknowledges, and
//! the TCP connection bounds what is in flight), and does not support channel recycling.

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, RtsCommand, RtsPdu};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::watch;

use crate::flow::{ReceiveWindow, SendWindow, channel_cookie, read_acks, receive_window};
use crate::pending::{PENDING_TIMEOUT, Pending};
use crate::transport::{StreamTransport, Transport, TransportReader, TransportWriter, read_pdu};
use crate::{Error, Result};

pub(crate) type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
pub(crate) type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// The legacy server response ([MS-RPCH] 2.1.1.2.1, 2.1.2.2.1).
const LEGACY_SERVER_RESPONSE: &[u8] = b"ncacn_http/1.0";
/// The receive window of the IN channel the server announces.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The connection time-out the server announces, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;
/// How long the first RTS PDU of a channel may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// RPC over HTTP v1: sends the legacy server response, then the connection carries plain RPC.
pub async fn accept_v1<S>(mut stream: S) -> Result<StreamTransport<S>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    stream.write_all(LEGACY_SERVER_RESPONSE).await?;
    stream.flush().await?;
    Ok(StreamTransport::new(stream))
}

enum Channel {
    Out {
        reader: BoxRead,
        writer: BoxWrite,
        version: u32,
        /// The cookie and receive window of the client's OUT channel (CONN/A2).
        cookie: Uuid,
        window: u32,
    },
    In {
        reader: BoxRead,
        writer: BoxWrite,
        version: u32,
        cookie: Uuid,
    },
}

/// Pairs the IN and OUT channels of RPC over HTTP v2 virtual connections by their connection cookie.
#[derive(Clone, Default)]
pub struct HttpChannels {
    pending: Pending<Channel>,
}

impl core::fmt::Debug for HttpChannels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpChannels")
            .field("pending", &self.pending.len())
            .finish()
    }
}

fn version_of(pdu: &RtsPdu) -> u32 {
    pdu.find(|c| match c {
        RtsCommand::Version(v) => Some(*v),
        _ => None,
    })
    .unwrap_or(rts::RTS_VERSION)
}

impl HttpChannels {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a connection accepted on the `ncacn_http` endpoint: sends the legacy server response and reads the
    /// channel's first RTS PDU. Returns the virtual connection once both of its channels came, `None` for the
    /// first one. Call it on a task per connection, as both channels must be read concurrently.
    pub async fn offer<S>(&self, mut stream: S) -> Result<Option<HttpServerTransport>>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        stream.write_all(LEGACY_SERVER_RESPONSE).await?;
        stream.flush().await?;
        let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_pdu(&mut stream))
            .await
            .map_err(|_| Error::protocol("no RTS PDU on the ncacn_http connection"))??;
        if !RtsPdu::is_rts(&first) {
            return Err(Error::protocol(
                "the ncacn_http connection does not start with an RTS PDU",
            ));
        }
        let rts = RtsPdu::decode(&first)?;
        let cookies: Vec<Uuid> = rts
            .commands
            .iter()
            .filter_map(|c| match c {
                RtsCommand::Cookie(cookie) => Some(*cookie),
                _ => None,
            })
            .collect();
        let Some(&connection) = cookies.first() else {
            return Err(Error::protocol("an RTS PDU without a connection cookie"));
        };
        let version = version_of(&rts);
        let (reader, writer) = tokio::io::split(stream);
        let (reader, writer): (BoxRead, BoxWrite) = (Box::new(reader), Box::new(writer));
        let channel = if rts.flags & rts::flags::OUT_CHANNEL != 0 {
            tracing::debug!(%connection, "ncacn_http OUT channel (CONN/A2)");
            Channel::Out {
                reader,
                writer,
                version,
                cookie: channel_cookie(&rts).unwrap_or(connection),
                window: receive_window(&rts).unwrap_or(RECEIVE_WINDOW),
            }
        } else if rts.flags & rts::flags::IN_CHANNEL != 0 {
            tracing::debug!(%connection, "ncacn_http IN channel (CONN/B2)");
            Channel::In {
                reader,
                writer,
                version,
                cookie: channel_cookie(&rts).unwrap_or(connection),
            }
        } else {
            return Err(Error::protocol(
                "neither CONN/A2 nor CONN/B2 on the ncacn_http connection",
            ));
        };

        let Some((channel, other)) = self.pending.pair(connection, channel, PENDING_TIMEOUT)? else {
            return Ok(None);
        };
        let (out_channel, in_channel) = match (channel, other) {
            (out @ Channel::Out { .. }, inn @ Channel::In { .. })
            | (inn @ Channel::In { .. }, out @ Channel::Out { .. }) => (out, inn),
            _ => {
                return Err(Error::protocol(
                    "two channels of the same kind for one virtual connection",
                ));
            }
        };
        let (
            Channel::Out {
                reader: out_reader,
                writer: mut out_writer,
                version: out_version,
                cookie: out_cookie,
                window: out_window,
            },
            Channel::In {
                reader: in_reader,
                writer: mut in_writer,
                version: in_version,
                cookie: in_cookie,
            },
        ) = (out_channel, in_channel)
        else {
            return Err(Error::protocol("unreachable channel pairing"));
        };
        let version = out_version.min(in_version).min(rts::RTS_VERSION);

        let c1 = RtsPdu::new(
            rts::flags::NONE,
            vec![
                RtsCommand::Version(version),
                RtsCommand::ReceiveWindowSize(RECEIVE_WINDOW),
                RtsCommand::ConnectionTimeout(CONNECTION_TIMEOUT),
            ],
        );
        out_writer.write_all(&c1.encode()).await?;
        out_writer.flush().await?;
        let b3 = RtsPdu::new(
            rts::flags::NONE,
            vec![
                RtsCommand::ReceiveWindowSize(RECEIVE_WINDOW),
                RtsCommand::Version(version),
            ],
        );
        in_writer.write_all(&b3.encode()).await?;
        in_writer.flush().await?;
        // The client sends only flow control acknowledgments on the OUT connection: they open its window.
        let out_window = Arc::new(SendWindow::new(out_cookie, out_window));
        // Its end is the virtual connection's ([MS-RPCH] 3.2.5.5.13), which the reader of the IN channel learns so.
        let (open, out_ended) = watch::channel(());
        let acknowledged = Arc::clone(&out_window);
        let writer_open = out_ended.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = read_acks(out_reader, acknowledged) => {}
                // Both halves are gone: the connection closes with this one.
                () = open.closed() => {}
            }
        });
        tracing::debug!(%connection, "ncacn_http virtual connection established");
        Ok(Some(HttpServerTransport {
            reader: HttpServerReader {
                in_channel: in_reader,
                acks: in_writer,
                window: ReceiveWindow::new(in_cookie, RECEIVE_WINDOW),
                out_ended,
            },
            writer: HttpServerWriter {
                out_channel: out_writer,
                window: out_window,
                _open: writer_open,
            },
        }))
    }
}

/// Ends a task with what holds it.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn drain(mut stream: BoxRead) {
    let mut buffer = [0; 1024];
    while let Ok(n) = stream.read(&mut buffer).await {
        if n == 0 {
            break;
        }
    }
}

/// The server's end of an RPC over HTTP v2 virtual connection: it reads the IN channel and writes the OUT channel.
pub struct HttpServerTransport {
    reader: HttpServerReader,
    writer: HttpServerWriter,
}

impl core::fmt::Debug for HttpServerTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpServerTransport").finish_non_exhaustive()
    }
}

impl Transport for HttpServerTransport {
    type Reader = HttpServerReader;
    type Writer = HttpServerWriter;

    fn split(self) -> (Self::Reader, Self::Writer) {
        (self.reader, self.writer)
    }
}

/// The IN channel, as the server reads it.
pub struct HttpServerReader {
    in_channel: BoxRead,
    /// The IN connection's other direction: the acknowledgments of what the server received.
    acks: BoxWrite,
    window: ReceiveWindow,
    /// Its sender goes away when the client closes the OUT channel.
    out_ended: watch::Receiver<()>,
}

impl core::fmt::Debug for HttpServerReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpServerReader").finish_non_exhaustive()
    }
}

impl TransportReader for HttpServerReader {
    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            let pdu = tokio::select! {
                biased;
                pdu = read_pdu(&mut self.in_channel) => pdu?,
                _ = self.out_ended.changed() => return Err(Error::Closed),
            };
            if !RtsPdu::is_rts(&pdu) {
                if let Some(ack) = self.window.consumed(pdu.len()) {
                    self.acks.write_all(&RtsPdu::flow_control_ack(ack).encode()).await?;
                    self.acks.flush().await?;
                }
                return Ok(pdu);
            }
            let rts = RtsPdu::decode(&pdu)?;
            if rts.flags & rts::flags::RECYCLE_CHANNEL != 0 {
                return Err(Error::protocol(
                    "the client recycles the IN channel, which is not supported",
                ));
            }
            tracing::trace!(?rts, "RTS PDU on the IN channel");
        }
    }
}

/// The OUT channel, as the server writes it.
pub struct HttpServerWriter {
    out_channel: BoxWrite,
    /// The client's receive window for the OUT channel.
    window: Arc<SendWindow>,
    /// Keeps the other direction of the OUT connection open.
    _open: watch::Receiver<()>,
}

impl core::fmt::Debug for HttpServerWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpServerWriter").finish_non_exhaustive()
    }
}

impl TransportWriter for HttpServerWriter {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        self.window.reserve(pdu.len()).await?;
        self.out_channel.write_all(pdu).await?;
        self.out_channel.flush().await?;
        Ok(())
    }

    async fn close(mut self) -> Result<()> {
        Ok(self.out_channel.shutdown().await?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::http::{HttpTransport, open_v1};

    /// The two ends of a virtual connection, on connections in memory.
    async fn connected() -> (HttpTransport, HttpServerTransport) {
        let channels = HttpChannels::new();
        let (found, mut transports) = tokio::sync::mpsc::channel(1);
        let connect = || {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let (channels, found) = (channels.clone(), found.clone());
            tokio::spawn(async move {
                if let Some(transport) = channels.offer(server).await.unwrap() {
                    let _ = found.send(transport).await;
                }
            });
            client
        };
        let client = HttpTransport::direct_on(connect(), connect()).await.unwrap();
        (client, transports.recv().await.unwrap())
    }

    #[tokio::test]
    async fn direct_virtual_connection() {
        let (client, server) = connected().await;
        let (mut client_reader, mut client_writer) = client.split();
        let (mut server_reader, mut server_writer) = server.split();
        // A request, then 200 responses of 1 KiB: the client acknowledges the OUT channel on the way.
        let mut request = vec![5, 0, 0, 3, 0x10, 0, 0, 0, 24, 0, 0, 0, 1, 0, 0, 0];
        request.extend_from_slice(&[0; 8]);
        client_writer.send(&request).await.unwrap();
        assert_eq!(server_reader.receive().await.unwrap(), request);
        let mut response = vec![5, 0, 2, 3, 0x10, 0, 0, 0, 0, 4, 0, 0, 1, 0, 0, 0];
        response.resize(1024, 0x77);
        for _ in 0..200 {
            server_writer.send(&response).await.unwrap();
            assert_eq!(client_reader.receive().await.unwrap(), response);
        }
        client_writer.send(&request).await.unwrap();
        assert_eq!(server_reader.receive().await.unwrap(), request);

        // The client closes its OUT channel only: the server waited on the IN channel for ever.
        drop(client_reader);
        let ended = tokio::time::timeout(Duration::from_secs(10), server_reader.receive()).await;
        assert!(
            ended
                .expect("the virtual connection ends with its OUT channel")
                .is_err()
        );
    }

    /// A server that drops the connection, as one that stops does: the OUT channel stayed open, and the client waited on it
    /// for ever.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_connection_closes_both_channels() {
        let (client, server) = connected().await;
        let (mut client_reader, _client_writer) = client.split();
        drop(server);
        let ended = tokio::time::timeout(Duration::from_secs(60), client_reader.receive()).await;
        assert!(ended.expect("the client learns it").is_err());
    }

    /// The server closes the connection after its last answers. The client could no longer acknowledge them, and lost
    /// those that it had not read yet.
    #[tokio::test]
    async fn the_last_answers_before_the_end() {
        let (client, server) = connected().await;
        let (server_reader, mut server_writer) = server.split();
        let mut response = vec![5, 0, 2, 3, 0x10, 0, 0, 0, 0, 4, 0, 0, 1, 0, 0, 0];
        response.resize(1024, 0x77);
        for _ in 0..50 {
            server_writer.send(&response).await.unwrap();
        }
        server_writer.close().await.unwrap();
        drop(server_reader);
        // Its connections close.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (mut client_reader, _client_writer) = client.split();
        for number in 0..50 {
            let received = client_reader.receive().await;
            assert_eq!(received.unwrap(), response, "response {number}");
        }
        assert!(client_reader.receive().await.is_err());
    }

    #[tokio::test]
    async fn version_1() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept_v1(server).await.unwrap() });
        let client = open_v1(client).await.unwrap();
        let server = server.await.unwrap();
        let (_, mut writer) = client.split();
        let (mut reader, _) = server.split();
        let mut pdu = vec![5, 0, 0, 3, 0x10, 0, 0, 0, 16, 0, 0, 0, 9, 0, 0, 0];
        pdu.truncate(16);
        writer.send(&pdu).await.unwrap();
        assert_eq!(reader.receive().await.unwrap(), pdu);
    }
}
