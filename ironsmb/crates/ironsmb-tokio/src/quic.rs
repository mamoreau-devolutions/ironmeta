//! SMB over QUIC ([MS-SMB2] 2.1): SMB 3.1.1 on one bidirectional QUIC stream ([RFC 9000]), ALPN `smb`, UDP
//! port 443 by default. The messages keep the Direct TCP framing; TLS 1.3 inside QUIC authenticates the server
//! by its certificate, and the SMB session is authenticated as over TCP.
//!
//! [RFC 9000]: https://www.rfc-editor.org/rfc/rfc9000

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The ALPN identification of SMB over QUIC.
pub const ALPN: &[u8] = b"smb";

/// The UDP port of SMB over QUIC.
pub const DEFAULT_PORT: u16 = 443;

/// How [`Client::connect_quic`](crate::Client::connect_quic) authenticates the server and waits for it.
#[derive(Clone)]
pub struct QuicOptions {
    /// An extra trusted certificate (DER, or PEM with one or more certificates), on top of the system's roots.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trusts only [`QuicOptions::ca_certificate`], not the system's roots.
    pub exclude_system_roots: bool,
    /// Longest the QUIC handshake may take.
    pub timeout: Duration,
    /// Offers the server to rely on QUIC's TLS instead of SMB encryption (SMB2_TRANSPORT_CAPABILITIES,
    /// [MS-SMB2] 2.2.3.1.5): when it accepts, sessions and shares are not SMB-encrypted on this connection.
    /// Not offered when the configuration requires encryption.
    pub accept_transport_security: bool,
    /// A certificate chain (DER, the client's first) and its private key (DER: PKCS #8, PKCS #1 or SEC1) to
    /// present when the server asks for one (SMB over QUIC client access control).
    pub client_certificate: Option<(Vec<Vec<u8>>, Vec<u8>)>,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            ca_certificate: None,
            exclude_system_roots: false,
            timeout: Duration::from_secs(15),
            accept_transport_security: false,
            client_certificate: None,
        }
    }
}

impl fmt::Debug for QuicOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicOptions")
            .field("ca_certificate", &self.ca_certificate.as_ref().map(Vec::len))
            .field("exclude_system_roots", &self.exclude_system_roots)
            .field("timeout", &self.timeout)
            .field("accept_transport_security", &self.accept_transport_security)
            .field(
                "client_certificate",
                &self.client_certificate.as_ref().map(|(chain, _)| chain.len()),
            )
            .finish()
    }
}

impl QuicOptions {
    /// Offers QUIC's security in place of SMB encryption (see [`QuicOptions::accept_transport_security`]).
    #[must_use]
    pub fn with_accept_transport_security(mut self, accept: bool) -> Self {
        self.accept_transport_security = accept;
        self
    }

    /// Trusts `certificate` (DER or PEM) too.
    #[must_use]
    pub fn with_ca_certificate(mut self, certificate: impl Into<Vec<u8>>) -> Self {
        self.ca_certificate = Some(certificate.into());
        self
    }

    /// Presents `chain` (DER, the client's first), whose key is `private_key` (DER), when the server asks for a
    /// client certificate.
    #[must_use]
    pub fn with_client_certificate(mut self, chain: Vec<Vec<u8>>, private_key: Vec<u8>) -> Self {
        self.client_certificate = Some((chain, private_key));
        self
    }

    /// Trusts only the extra certificate.
    #[must_use]
    pub fn with_exclude_system_roots(mut self, exclude: bool) -> Self {
        self.exclude_system_roots = exclude;
        self
    }
}

/// The QUIC stream an SMB connection runs on, with the connection and endpoint it needs alive.
pub(crate) struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl AsyncRead for QuicStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Connects to `addr`, authenticates it as `server_name` and opens the stream SMB runs on.
pub(crate) async fn connect(addr: SocketAddr, server_name: &str, options: &QuicOptions) -> io::Result<QuicStream> {
    connect_with(aws_lc_rs::default_provider(), addr, server_name, options).await
}

async fn connect_with(
    provider: CryptoProvider,
    addr: SocketAddr,
    server_name: &str,
    options: &QuicOptions,
) -> io::Result<QuicStream> {
    let mut tls = client_config(provider, options)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // Idle SMB connections (a session waiting for a break or a notification) stay open.
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    config.transport_config(Arc::new(transport));

    let bind = if addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(config);
    let connecting = endpoint
        .connect(addr, server_name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let connection = tokio::time::timeout(options.timeout, connecting)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake timed out"))?
        .map_err(io::Error::other)?;
    let (send, recv) = connection.open_bi().await.map_err(io::Error::other)?;
    tracing::debug!(%addr, server_name, "QUIC connection established");
    Ok(QuicStream {
        send,
        recv,
        _connection: connection,
        _endpoint: endpoint,
    })
}

fn client_config(provider: CryptoProvider, options: &QuicOptions) -> io::Result<ClientConfig> {
    let ca = options.ca_certificate.as_deref();
    // QUIC needs TLS 1.3.
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?;
    let mut roots = RootCertStore::empty();
    if !options.exclude_system_roots {
        let native = rustls_native_certs::load_native_certs();
        for error in &native.errors {
            tracing::debug!(%error, "failed to load a native root certificate");
        }
        roots.add_parsable_certificates(native.certs);
    }
    if let Some(ca) = ca {
        let certificates = if ca.starts_with(b"-----BEGIN") {
            CertificateDer::pem_slice_iter(ca)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            vec![CertificateDer::from(ca.to_vec())]
        };
        for certificate in certificates {
            roots
                .add(certificate)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
    }
    let builder = builder.with_root_certificates(roots);
    match &options.client_certificate {
        None => Ok(builder.with_no_client_auth()),
        Some((chain, key)) => {
            let key =
                PrivateKeyDer::try_from(key.clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let chain = chain.iter().cloned().map(CertificateDer::from).collect();
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
        }
    }
}

#[cfg(test)]
#[cfg(feature = "kdc-proxy")]
mod tests {
    use ironsmb_server::{Server, ServerConfig, ServerHandle};
    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs::kx_group;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::test_tls;

    fn trusting(certificate: Vec<u8>) -> QuicOptions {
        QuicOptions::default()
            .with_ca_certificate(certificate)
            .with_exclude_system_roots(true)
    }

    /// The test server, as anybody gets it.
    async fn smb_server() -> (ServerHandle, SocketAddr, QuicOptions) {
        smb_server_with(ServerConfig::default()).await
    }

    async fn smb_server_with(config: ServerConfig) -> (ServerHandle, SocketAddr, QuicOptions) {
        let (certificate, key) = test_tls::certificate();
        let server = Server::bind("127.0.0.1:0", config)
            .await
            .unwrap()
            .with_quic("127.0.0.1:0".parse().unwrap(), vec![certificate.clone()], key)
            .unwrap();
        let addr = server.quic_addr().unwrap();
        (server.spawn(), addr, trusting(certificate))
    }

    /// The time to log in counts from the QUIC connection: the server does not know of a stream on which nothing was
    /// sent.
    #[tokio::test]
    async fn connections_without_a_stream_end() {
        let config = ServerConfig {
            login_timeout: Duration::from_secs(1),
            ..ServerConfig::default()
        };
        let (server, addr, options) = smb_server_with(config).await;
        let silent = connect(addr, "localhost", &options).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(15), silent._connection.closed()).await;
        assert!(
            matches!(ended, Ok(quinn::ConnectionError::ApplicationClosed(_))),
            "{ended:?}"
        );
        server.shutdown().await;
    }

    /// The end of a QUIC connection drops what the peer did not read yet: the server leaves that to the client.
    #[tokio::test]
    async fn the_last_answer_gets_to_a_slow_client() {
        let (server, addr, options) = smb_server().await;
        let mut stream = connect(addr, "localhost", &options).await.unwrap();
        // The SMB1 NEGOTIATE of Windows clients.
        let mut frame = b"\xFFSMB\x72".to_vec();
        frame.resize(33, 0);
        frame.extend(b"\x22\0\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0");
        let frame = crate::pdu::transport_frame(&frame).unwrap();
        stream.write_all(&frame).await.unwrap();
        stream.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer[4..8], *b"\xFESMB");
        drop(stream);
        server.shutdown().await;
    }

    /// The client as anybody uses it, with a server that has every group, then servers without ML-KEM: X25519 comes
    /// with the first flight, P-384 takes a HelloRetryRequest.
    #[tokio::test]
    async fn the_client_negotiates_a_post_quantum_group_with_a_fallback() {
        for (provider, expected) in [
            (aws_lc_rs::default_provider(), NamedGroup::X25519MLKEM768),
            (test_tls::only(kx_group::X25519), NamedGroup::X25519),
            (test_tls::only(kx_group::SECP384R1), NamedGroup::secp384r1),
        ] {
            let (provider, negotiated) = test_tls::recording(provider);
            let (mut tls, certificate) = test_tls::server(provider);
            tls.alpn_protocols = vec![ALPN.to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
            let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                connection.closed().await;
            });
            let stream = connect(addr, "localhost", &trusting(certificate)).await.unwrap();
            assert_eq!(negotiated.take(), [expected]);
            stream._connection.close(0u32.into(), b"");
            server.await.unwrap();
        }
    }

    /// The server as anybody uses it, with the client's defaults, then clients without ML-KEM.
    #[tokio::test]
    async fn the_server_negotiates_a_post_quantum_group_with_a_fallback() {
        let (server, addr, options) = smb_server().await;
        for (provider, expected) in [
            (aws_lc_rs::default_provider(), NamedGroup::X25519MLKEM768),
            (test_tls::only(kx_group::X25519), NamedGroup::X25519),
            (test_tls::only(kx_group::SECP384R1), NamedGroup::secp384r1),
        ] {
            let (provider, negotiated) = test_tls::recording(provider);
            let _stream = connect_with(provider, addr, "localhost", &options).await.unwrap();
            assert_eq!(negotiated.take(), [expected]);
        }
        server.shutdown().await;
    }

    /// The ML-KEM key share makes the ClientHello span two Initial packets; they may arrive in any order.
    #[tokio::test]
    async fn a_client_hello_in_two_packets_may_arrive_reordered() {
        let (server, addr, options) = smb_server().await;
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(addr).await.unwrap();
        let relay = front.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut first, mut second) = ([0u8; 2048], [0u8; 2048]);
            let (first_len, client) = front.recv_from(&mut first).await.unwrap();
            // Well before the client sends its first packet again (after a second).
            let (second_len, _) = tokio::time::timeout(Duration::from_millis(500), front.recv_from(&mut second))
                .await
                .expect("a second packet before any answer")
                .unwrap();
            back.send(&second[..second_len]).await.unwrap();
            back.send(&first[..first_len]).await.unwrap();
            loop {
                tokio::select! {
                    Ok((n, _)) = front.recv_from(&mut first) => drop(back.send(&first[..n]).await),
                    Ok(n) = back.recv(&mut second) => drop(front.send_to(&second[..n], client).await),
                }
            }
        });
        let (provider, negotiated) = test_tls::recording(aws_lc_rs::default_provider());
        let stream = connect_with(provider, relay, "localhost", &options).await.unwrap();
        assert_eq!(negotiated.take(), [NamedGroup::X25519MLKEM768]);
        drop(stream);
        task.abort();
        server.shutdown().await;
    }
}
