//! `ncacn_http`: RPC over HTTP ([MS-RPCH]).
//!
//! - [`HttpTransport::through_proxy`]: RPC over HTTP v2 through an RPC proxy (`/rpc/rpcproxy.dll`): an IN channel
//!   (`RPC_IN_DATA`) and an OUT channel (`RPC_OUT_DATA`) on two HTTP connections, set up with CONN/A1, CONN/B1,
//!   CONN/A3 and CONN/C2. The caller provides the two connections (TCP, or TLS for `https`).
//! - [`HttpTransport::direct`]: RPC over HTTP v2 straight to the server's `ncacn_http` endpoint (port 593 for the
//!   endpoint mapper), the client playing the proxies' part: CONN/A2 on the OUT connection, CONN/B2 on the IN
//!   connection, then CONN/C1.
//! - [`connect_v1`]: RPC over HTTP v1 to the server's endpoint: after the legacy server response, plain
//!   connection-oriented RPC on one TCP connection.
//!
//! - The server side, for an RPC server or a proxy accepting RPC over HTTP: [`HttpChannels`] pairs the IN and
//!   OUT connections of v2 virtual connections into an [`HttpServerTransport`]; [`accept_v1`] serves v1.
//! - The RPC proxy's side: [`RpcProxyChannels`] takes the client's `RPC_IN_DATA` and `RPC_OUT_DATA`
//!   connections, authenticates them ([`HttpAuthenticator`]) and pairs them into a [`ProxiedConnection`].
//! - HTTP authentication to the proxy: Basic ([`ProxyOptions::authorization`]), NTLM or Negotiate
//!   ([`ProxyOptions::auth`], a [`ProxyAuth`]).
//!
//! The transport acknowledges what it receives on the OUT channel (flow control). It does not recycle channels:
//! a virtual connection lasts as long as the IN channel's content length (1 GiB) and the OUT channel's
//! lifetime.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::{self, FlowControlAck, RtsPdu};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::dcom::new_cid;
pub use crate::http_auth::{HttpAcceptor, HttpAuthStep, HttpAuthenticator, ProxyAuth, ProxyAuthFactory};
pub use crate::http_proxy::{ProxiedConnection, RpcProxyChannels};
pub use crate::http_server::{HttpChannels, HttpServerReader, HttpServerTransport, HttpServerWriter, accept_v1};
use crate::transport::{StreamTransport, TcpTransport, Transport, TransportReader, TransportWriter, read_pdu};
use crate::{Error, Result};

type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// The legacy server response ([MS-RPCH] 2.1.1.2.1, 2.1.2.2.1).
const LEGACY_SERVER_RESPONSE: &[u8] = b"ncacn_http/1.0";
/// The receive window of the OUT channel.
const RECEIVE_WINDOW: u32 = 0x1_0000;
/// The content length of the IN channel request, and the lifetime of the channels.
const CHANNEL_LIFETIME: u32 = 0x4000_0000;
/// Connection time-out announced to the server, in milliseconds.
const CONNECTION_TIMEOUT: u32 = 120_000;
/// The body of an echo request, as Windows clients send it ([MS-RPCH] 2.1.2.1.5, note 12).
const ECHO_BODY: [u8; 4] = [0xF8, 0xE8, 0x18, 0x08];
/// Keep-alive interval asked of the inbound proxy, in milliseconds.
const KEEPALIVE: u32 = 300_000;

/// Where flow control acknowledgments of the OUT channel go.
#[derive(Clone)]
struct AckSink {
    writer: Arc<Mutex<BoxWrite>>,
    /// Through the IN channel to the outbound proxy, or straight to the server on the OUT connection.
    through_in_channel: bool,
}

/// RPC over HTTP v2: a virtual connection made of an IN and an OUT channel.
pub struct HttpTransport {
    reader: HttpReader,
    writer: HttpWriter,
}

impl core::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpTransport").finish_non_exhaustive()
    }
}

/// How to reach the server through an RPC proxy.
#[derive(Debug, Clone)]
pub struct ProxyOptions {
    /// The `Host` header: the proxy's name.
    pub proxy_host: String,
    /// The server and its `ncacn_http` port, as the proxy resolves them (`server:593`).
    pub server: String,
    pub port: u16,
    /// The proxy's path, by default `/rpc/rpcproxy.dll`.
    pub path: String,
    /// An `Authorization` header value for the proxy (`Basic ...`), sent with each request, if it needs one.
    pub authorization: Option<String>,
    /// NTLM or Negotiate authentication of each connection to the proxy, before its channel request.
    pub auth: Option<ProxyAuth>,
}

impl ProxyOptions {
    pub fn new(proxy_host: impl Into<String>, server: impl Into<String>, port: u16) -> Self {
        Self {
            proxy_host: proxy_host.into(),
            server: server.into(),
            port,
            path: String::from("/rpc/rpcproxy.dll"),
            authorization: None,
            auth: None,
        }
    }

    fn request(&self, method: &str, content_length: u32) -> Vec<u8> {
        self.head(method, content_length, self.authorization.as_deref())
    }

    /// An echo request ([MS-RPCH] 2.1.2.1.5) carrying an authentication leg, with the body of Windows clients
    /// (IIS answers an empty one with 500).
    fn echo(&self, method: &str, authorization: &str) -> Vec<u8> {
        let mut request = self.head(method, ECHO_BODY.len() as u32, Some(authorization));
        request.extend_from_slice(&ECHO_BODY);
        request
    }

    fn head(&self, method: &str, content_length: u32, authorization: Option<&str>) -> Vec<u8> {
        let mut request = format!(
            "{method} {}?{}:{} HTTP/1.1\r\nAccept: application/rpc\r\nCache-Control: no-cache\r\n\
             Connection: Keep-Alive\r\nContent-Length: {content_length}\r\nHost: {}\r\nPragma: No-cache\r\n\
             User-Agent: MSRPC\r\n",
            self.path, self.server, self.port, self.proxy_host
        );
        if let Some(authorization) = authorization {
            request.push_str("Authorization: ");
            request.push_str(authorization);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        request.into_bytes()
    }
}

async fn read_legacy_response<R: AsyncRead + Unpin>(stream: &mut R) -> Result<()> {
    let mut banner = [0; LEGACY_SERVER_RESPONSE.len()];
    stream.read_exact(&mut banner).await?;
    if banner != LEGACY_SERVER_RESPONSE {
        return Err(Error::protocol(
            "the server did not send the ncacn_http legacy server response",
        ));
    }
    Ok(())
}

/// Reads an RTS PDU, skipping pings and acknowledgments.
async fn read_rts<R: AsyncRead + Unpin>(stream: &mut R, what: &str) -> Result<RtsPdu> {
    loop {
        let pdu = read_pdu(stream).await?;
        if !RtsPdu::is_rts(&pdu) {
            return Err(Error::protocol(format!("a data PDU instead of {what}")));
        }
        let rts = RtsPdu::decode(&pdu)?;
        if rts.flags & (rts::flags::PING | rts::flags::OTHER_CMD) != 0 {
            continue;
        }
        return Ok(rts);
    }
}

/// Reads an HTTP response header; fails unless the status is 200.
async fn read_http_response<R: AsyncRead + Unpin>(stream: &mut R) -> Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err(Error::protocol("HTTP response header too long"));
        }
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let status = head.lines().next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(Error::protocol(format!("the RPC proxy answered {status}")));
    }
    Ok(())
}

impl HttpTransport {
    /// RPC over HTTP v2 through an RPC proxy, on two connections to it (`in_channel` and `out_channel`).
    pub async fn through_proxy<I, O>(in_channel: I, out_channel: O, options: &ProxyOptions) -> Result<Self>
    where
        I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        O: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (mut in_channel, mut out_channel) = (in_channel, out_channel);
        if let Some(auth) = &options.auth {
            auth.authenticate(&mut out_channel, |a| options.echo("RPC_OUT_DATA", a))
                .await?;
            auth.authenticate(&mut in_channel, |a| options.echo("RPC_IN_DATA", a))
                .await?;
        }
        let connection = new_cid();
        let in_cookie = new_cid();
        let out_cookie = new_cid();
        let (in_read, mut in_write) = tokio::io::split(in_channel);
        let (mut out_read, mut out_write) = tokio::io::split(out_channel);

        let mut out_request = options.request("RPC_OUT_DATA", 76);
        out_request.extend_from_slice(&RtsPdu::conn_a1(connection, out_cookie, RECEIVE_WINDOW).encode());
        out_write.write_all(&out_request).await?;
        out_write.flush().await?;
        let mut in_request = options.request("RPC_IN_DATA", CHANNEL_LIFETIME);
        in_request.extend_from_slice(
            &RtsPdu::conn_b1(connection, in_cookie, CHANNEL_LIFETIME, KEEPALIVE, new_cid()).encode(),
        );
        in_write.write_all(&in_request).await?;
        in_write.flush().await?;

        read_http_response(&mut out_read).await?;
        read_rts(&mut out_read, "CONN/A3").await?;
        let c2 = read_rts(&mut out_read, "CONN/C2").await?;
        if c2.commands.len() != 3 {
            return Err(Error::protocol("unexpected RTS PDU instead of CONN/C2"));
        }
        // The proxy answers the IN channel only on errors: drain it so that it does not fill up.
        tokio::spawn(drain(Box::new(in_read)));
        let in_writer: Arc<Mutex<BoxWrite>> = Arc::new(Mutex::new(Box::new(in_write)));
        // The OUT channel's request body is complete: nothing else is written on it.
        drop(out_write);
        Ok(Self::assemble(
            Box::new(out_read),
            Arc::clone(&in_writer),
            AckSink {
                writer: in_writer,
                through_in_channel: true,
            },
            out_cookie,
            Some(u64::from(CHANNEL_LIFETIME) - 128),
        ))
    }

    /// RPC over HTTP v2 directly to the server's `ncacn_http` endpoint, such as port 593.
    pub async fn direct(host: &str, port: u16) -> Result<Self> {
        let connection = new_cid();
        let in_cookie = new_cid();
        let out_cookie = new_cid();
        let out_stream = TcpStream::connect((host, port)).await?;
        out_stream.set_nodelay(true)?;
        let in_stream = TcpStream::connect((host, port)).await?;
        in_stream.set_nodelay(true)?;
        let client = in_stream
            .local_addr()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip());
        let (mut out_read, mut out_write) = out_stream.into_split();
        let (mut in_read, mut in_write) = in_stream.into_split();
        read_legacy_response(&mut out_read).await?;
        read_legacy_response(&mut in_read).await?;

        out_write
            .write_all(&RtsPdu::conn_a2(connection, out_cookie, CHANNEL_LIFETIME, RECEIVE_WINDOW).encode())
            .await?;
        out_write.flush().await?;
        in_write
            .write_all(
                &RtsPdu::conn_b2(
                    connection,
                    in_cookie,
                    RECEIVE_WINDOW,
                    CONNECTION_TIMEOUT,
                    new_cid(),
                    client,
                )
                .encode(),
            )
            .await?;
        in_write.flush().await?;
        let c1 = read_rts(&mut out_read, "CONN/C1").await?;
        if c1.commands.len() != 3 {
            return Err(Error::protocol("unexpected RTS PDU instead of CONN/C1"));
        }
        // The server answers CONN/B2 with CONN/B3 on the IN connection, then acknowledges what it receives.
        tokio::spawn(drain(Box::new(in_read)));
        Ok(Self::assemble(
            Box::new(out_read),
            Arc::new(Mutex::new(Box::new(in_write))),
            AckSink {
                writer: Arc::new(Mutex::new(Box::new(out_write))),
                through_in_channel: false,
            },
            out_cookie,
            None,
        ))
    }

    fn assemble(
        out: BoxRead,
        in_writer: Arc<Mutex<BoxWrite>>,
        acks: AckSink,
        out_cookie: Uuid,
        in_budget: Option<u64>,
    ) -> Self {
        Self {
            reader: HttpReader {
                out,
                acks,
                out_cookie,
                received: 0,
                unacknowledged: 0,
            },
            writer: HttpWriter {
                in_channel: in_writer,
                remaining: in_budget,
            },
        }
    }
}

/// Reads and drops what a channel sends back.
async fn drain(mut stream: BoxRead) {
    let mut buffer = [0; 1024];
    while let Ok(n) = stream.read(&mut buffer).await {
        if n == 0 {
            break;
        }
    }
}

/// The OUT channel.
pub struct HttpReader {
    out: BoxRead,
    acks: AckSink,
    out_cookie: Uuid,
    received: u32,
    unacknowledged: u32,
}

impl core::fmt::Debug for HttpReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpReader")
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

/// The IN channel.
pub struct HttpWriter {
    in_channel: Arc<Mutex<BoxWrite>>,
    /// What the IN channel request's content length still allows, through a proxy.
    remaining: Option<u64>,
}

impl core::fmt::Debug for HttpWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpWriter").finish_non_exhaustive()
    }
}

impl Transport for HttpTransport {
    type Reader = HttpReader;
    type Writer = HttpWriter;

    fn split(self) -> (Self::Reader, Self::Writer) {
        (self.reader, self.writer)
    }
}

impl HttpReader {
    /// Acknowledges the data received once half of the window is used ([MS-RPCH] 3.2.1.1.5.1.2).
    async fn acknowledge(&mut self, len: u32) -> Result<()> {
        self.received = self.received.wrapping_add(len);
        self.unacknowledged = self.unacknowledged.saturating_add(len);
        if self.unacknowledged < RECEIVE_WINDOW / 2 {
            return Ok(());
        }
        self.unacknowledged = 0;
        let ack = FlowControlAck {
            bytes_received: self.received,
            available_window: RECEIVE_WINDOW,
            channel_cookie: self.out_cookie,
        };
        let pdu = if self.acks.through_in_channel {
            RtsPdu::flow_control_ack_to(rts::destination::OUT_PROXY, ack)
        } else {
            RtsPdu::flow_control_ack(ack)
        };
        tracing::debug!(
            bytes_received = self.received,
            "flow control acknowledgment of the OUT channel"
        );
        let mut writer = self.acks.writer.lock().await;
        writer.write_all(&pdu.encode()).await?;
        writer.flush().await?;
        Ok(())
    }
}

impl TransportReader for HttpReader {
    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            let pdu = read_pdu(&mut self.out).await?;
            if !RtsPdu::is_rts(&pdu) {
                self.acknowledge(u32::try_from(pdu.len()).unwrap_or(u32::MAX)).await?;
                return Ok(pdu);
            }
            let rts = RtsPdu::decode(&pdu)?;
            // OUT channel recycling (OUT_R1/A2 and the rest) is not implemented.
            if rts.flags & rts::flags::RECYCLE_CHANNEL != 0 {
                return Err(Error::protocol(
                    "the server recycles the OUT channel, which is not supported",
                ));
            }
            tracing::trace!(?rts, "RTS PDU on the OUT channel");
        }
    }
}

impl TransportWriter for HttpWriter {
    async fn send(&mut self, pdu: &[u8]) -> Result<()> {
        if let Some(remaining) = &mut self.remaining {
            let len = pdu.len() as u64;
            if len > *remaining {
                return Err(Error::protocol(
                    "the IN channel is used up (channel recycling is not supported)",
                ));
            }
            *remaining -= len;
        }
        let mut in_channel = self.in_channel.lock().await;
        in_channel.write_all(pdu).await?;
        in_channel.flush().await?;
        Ok(())
    }

    async fn close(self) -> Result<()> {
        Ok(self.in_channel.lock().await.shutdown().await?)
    }
}

/// RPC over HTTP v1 straight to the server's `ncacn_http` endpoint: plain RPC after the legacy server response.
pub async fn connect_v1(host: &str, port: u16) -> Result<TcpTransport> {
    let mut stream = TcpStream::connect((host, port)).await?;
    stream.set_nodelay(true)?;
    read_legacy_response(&mut stream).await?;
    Ok(StreamTransport::new(stream))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use ironmsrpc_pdu::rts::RtsCommand;
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    use super::*;

    async fn read_request<R: AsyncRead + Unpin>(stream: &mut BufReader<R>) -> (String, Vec<String>) {
        let mut request_line = String::new();
        stream.read_line(&mut request_line).await.unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            headers.push(line.trim_end().to_owned());
        }
        (request_line.trim_end().to_owned(), headers)
    }

    fn data_pdu(len: u16) -> Vec<u8> {
        let mut pdu = vec![0; usize::from(len)];
        pdu[..4].copy_from_slice(&[5, 0, 2, 3]);
        pdu[4] = 0x10;
        pdu[8..10].copy_from_slice(&len.to_le_bytes());
        pdu
    }

    #[tokio::test]
    async fn virtual_connection_through_a_proxy() {
        let (in_client, in_proxy) = tokio::io::duplex(1 << 20);
        let (out_client, out_proxy) = tokio::io::duplex(1 << 20);
        let proxy = tokio::spawn(async move {
            let (out_read, mut out_write) = tokio::io::split(out_proxy);
            let mut out_read = BufReader::new(out_read);
            let (line, headers) = read_request(&mut out_read).await;
            assert_eq!(line, "RPC_OUT_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1");
            assert!(headers.contains(&String::from("Content-Length: 76")));
            assert!(headers.contains(&String::from("Authorization: Basic dXNlcjpwYXNz")));
            let a1 = RtsPdu::decode(&read_pdu(&mut out_read).await.unwrap()).unwrap();
            assert_eq!(a1.commands.len(), 4);
            let out_cookie = match a1.commands[2] {
                RtsCommand::Cookie(cookie) => cookie,
                _ => panic!("no OUT channel cookie"),
            };

            let (in_read, _in_write) = tokio::io::split(in_proxy);
            let mut in_read = BufReader::new(in_read);
            let (line, headers) = read_request(&mut in_read).await;
            assert_eq!(line, "RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1");
            assert!(headers.contains(&format!("Content-Length: {CHANNEL_LIFETIME}")));
            let b1 = RtsPdu::decode(&read_pdu(&mut in_read).await.unwrap()).unwrap();
            assert_eq!(b1.commands.len(), 6);

            let mut response =
                b"HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: 1073741824\r\n\r\n".to_vec();
            response.extend_from_slice(
                &RtsPdu::new(rts::flags::NONE, vec![RtsCommand::ConnectionTimeout(120_000)]).encode(),
            );
            response.extend_from_slice(
                &RtsPdu::new(
                    rts::flags::NONE,
                    vec![
                        RtsCommand::Version(1),
                        RtsCommand::ReceiveWindowSize(0x1_0000),
                        RtsCommand::ConnectionTimeout(120_000),
                    ],
                )
                .encode(),
            );
            // A ping, then data: 40 PDUs of 1000 bytes, past half of the receive window.
            response.extend_from_slice(&RtsPdu::new(rts::flags::PING, Vec::new()).encode());
            for _ in 0..40 {
                response.extend_from_slice(&data_pdu(1000));
            }
            out_write.write_all(&response).await.unwrap();

            // A request on the IN channel, then the acknowledgment for the OUT channel.
            assert_eq!(read_pdu(&mut in_read).await.unwrap(), data_pdu(24));
            let ack = RtsPdu::decode(&read_pdu(&mut in_read).await.unwrap()).unwrap();
            assert_eq!(ack.commands[0], RtsCommand::Destination(rts::destination::OUT_PROXY));
            match ack.commands[1] {
                RtsCommand::FlowControlAck(ack) => {
                    assert_eq!(ack.bytes_received, 33_000);
                    assert_eq!(ack.channel_cookie, out_cookie);
                }
                _ => panic!("no FlowControlAck"),
            }
        });

        let mut options = ProxyOptions::new("proxy", "server", 593);
        options.authorization = Some(String::from("Basic dXNlcjpwYXNz"));
        let transport = HttpTransport::through_proxy(in_client, out_client, &options)
            .await
            .unwrap();
        let (mut reader, mut writer) = transport.split();
        writer.send(&data_pdu(24)).await.unwrap();
        for _ in 0..40 {
            assert_eq!(reader.receive().await.unwrap(), data_pdu(1000));
        }
        proxy.await.unwrap();
    }
}
