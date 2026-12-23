//! Listener and connection tasks.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tracing::{debug, warn};

use crate::config::ServerConfig;
use crate::connection::{SessionTable, Shared, serve};
use crate::durable::DurableTable;
use crate::handlers::finish_open;
use crate::locks::LockTable;
use crate::notify::ChangeHub;
use crate::oplocks::OplockTable;
use crate::security::SecurityTable;

/// An SMB server bound to a TCP address.
pub struct Server {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    sessions: Arc<SessionTable>,
    #[cfg(all(feature = "quic", not(target_family = "wasm")))]
    quic: Option<quinn::Endpoint>,
}

/// A QUIC connection attempt (none without the `quic` feature).
#[cfg(all(feature = "quic", not(target_family = "wasm")))]
type QuicIncoming = quinn::Incoming;
#[cfg(not(all(feature = "quic", not(target_family = "wasm"))))]
type QuicIncoming = ();

impl Server {
    /// Binds to `addr` (use port 0 for an ephemeral port).
    pub async fn bind(addr: impl ToSocketAddrs, config: ServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            sessions: Arc::new(SessionTable::default()),
            #[cfg(all(feature = "quic", not(target_family = "wasm")))]
            quic: None,
        })
    }

    /// Also accepts SMB over QUIC ([MS-SMB2] 2.1) on UDP `addr` (port 0 for an ephemeral port), with ALPN `smb`,
    /// presenting `certificate_chain` (DER, the server's first) and its PKCS #8 `private_key` (DER).
    #[cfg(all(feature = "quic", not(target_family = "wasm")))]
    pub fn with_quic(
        self,
        addr: SocketAddr,
        certificate_chain: Vec<Vec<u8>>,
        private_key: Vec<u8>,
    ) -> io::Result<Self> {
        self.with_quic_client_auth(addr, certificate_chain, private_key, Vec::new())
    }

    /// [`Server::with_quic`], and with client access control when `client_roots` (DER) is not empty: a client
    /// must present a certificate that chains to one of them, or its QUIC connection fails.
    #[cfg(all(feature = "quic", not(target_family = "wasm")))]
    pub fn with_quic_client_auth(
        mut self,
        addr: SocketAddr,
        certificate_chain: Vec<Vec<u8>>,
        private_key: Vec<u8>,
        client_roots: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?;
        let builder = if client_roots.is_empty() {
            builder.with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            for root in client_roots {
                roots
                    .add(CertificateDer::from(root))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            builder.with_client_cert_verifier(verifier)
        };
        let mut tls = builder
            .with_single_cert(
                certificate_chain.into_iter().map(CertificateDer::from).collect(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key)),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        tls.alpn_protocols = vec![b"smb".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        self.quic = Some(quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            addr,
        )?);
        Ok(self)
    }

    /// The UDP address of the QUIC endpoint, when there is one.
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        #[cfg(all(feature = "quic", not(target_family = "wasm")))]
        {
            self.quic.as_ref().and_then(|endpoint| endpoint.local_addr().ok())
        }
        #[cfg(not(all(feature = "quic", not(target_family = "wasm"))))]
        {
            None
        }
    }

    /// The next QUIC connection attempt; never without a QUIC endpoint.
    async fn accept_quic(&self) -> Option<QuicIncoming> {
        #[cfg(all(feature = "quic", not(target_family = "wasm")))]
        if let Some(endpoint) = &self.quic {
            return endpoint.accept().await;
        }
        std::future::pending().await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    /// Accepts connections until the future is dropped.
    pub async fn run(self) -> io::Result<()> {
        let (_tx, rx) = oneshot::channel();
        let (_streams, given) = mpsc::unbounded_channel();
        self.run_until(rx, given).await
    }

    /// Runs the server in a background task.
    pub fn spawn(self) -> ServerHandle {
        let local_addr = self.local_addr();
        let quic_addr = self.quic_addr();
        let (tx, rx) = oneshot::channel();
        let (streams, given) = mpsc::unbounded_channel();
        let sessions = Arc::clone(&self.sessions);
        let task = tokio::spawn(async move {
            if let Err(error) = self.run_until(rx, given).await {
                warn!(%error, "server stopped");
            }
        });
        ServerHandle {
            local_addr,
            quic_addr,
            sessions,
            streams,
            shutdown: Some(tx),
            task,
        }
    }

    async fn run_until(
        self,
        mut shutdown: oneshot::Receiver<()>,
        mut streams: mpsc::UnboundedReceiver<Given>,
    ) -> io::Result<()> {
        // Dropping the set aborts the connections when the server stops.
        let mut connections = JoinSet::new();
        let shared = Shared {
            config: Arc::clone(&self.config),
            locks: Arc::new(LockTable::default()),
            changes: ChangeHub::default(),
            oplocks: Arc::new(OplockTable::default()),
            durable: Arc::new(DurableTable::default()),
            sessions: Arc::clone(&self.sessions),
            security: Arc::new(SecurityTable::default()),
        };
        let Shared {
            locks,
            changes,
            oplocks,
            durable,
            ..
        } = shared.clone();
        let mut scavenger = tokio::time::interval(Duration::from_millis(250));
        scavenger.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut next_connection = 0u64;
        loop {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                // Durable opens nobody reclaimed in time ([MS-SMB2] 3.3.6.2).
                now = scavenger.tick() => {
                    for parked in durable.expired(now.into_std()) {
                        debug!(path = %parked.open.path.display(), "durable open expired");
                        finish_open(&locks, &changes, &oplocks, parked.owner.file, parked.open);
                    }
                }
                accepted = self.listener.accept() => {
                    // A failed accept concerns one connection (reset before it was accepted, on Windows) or is
                    // transient (out of descriptors): the server and its other connections go on.
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            warn!(%error, "accept failed");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    debug!(%peer, "connection accepted");
                    let shared = shared.clone();
                    next_connection += 1;
                    let id = next_connection;
                    let local_addr = stream.local_addr().ok();
                    connections.spawn(async move {
                        if let Err(error) = serve(stream, local_addr, false, shared, id, async {}).await {
                            debug!(%peer, %error, "connection ended");
                        }
                    });
                }
                Some(given) = streams.recv() => {
                    next_connection += 1;
                    connections.spawn(given(shared.clone(), next_connection));
                }
                Some(incoming) = self.accept_quic() => {
                    let shared = shared.clone();
                    next_connection += 1;
                    let id = next_connection;
                    connections.spawn(serve_quic(incoming, shared, id));
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }
}

/// Serves a QUIC connection: its first bidirectional stream carries SMB.
#[cfg(all(feature = "quic", not(target_family = "wasm")))]
async fn serve_quic(incoming: QuicIncoming, shared: Shared, id: u64) {
    let peer = incoming.remote_address();
    let connection = match incoming.await {
        Ok(connection) => connection,
        Err(error) => {
            debug!(%peer, %error, "QUIC handshake failed");
            return;
        }
    };
    let (send, recv) = match tokio::time::timeout(shared.config.login_timeout, connection.accept_bi()).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            debug!(%peer, %error, "QUIC connection without a stream");
            return;
        }
        Err(_) => {
            debug!(%peer, "QUIC connection whose client opens no stream");
            return;
        }
    };
    debug!(%peer, "QUIC connection accepted");
    let local_addr = connection
        .local_ip()
        .map(|ip| SocketAddr::new(ip, 0))
        .or_else(|| Some(SocketAddr::from(([127, 0, 0, 1], 0))));
    let stream = tokio::io::join(recv, send);
    // The end of the connection would drop what the client did not read yet.
    let client_closed = async {
        connection.closed().await;
    };
    if let Err(error) = serve(stream, local_addr, true, shared, id, client_closed).await {
        debug!(%peer, %error, "connection ended");
    }
    connection.close(0u32.into(), b"");
}

/// Never called: without a QUIC endpoint, no attempt arrives.
#[cfg(not(all(feature = "quic", not(target_family = "wasm"))))]
async fn serve_quic((): QuicIncoming, _shared: Shared, _id: u64) {}

/// Serves a stream that [`ServerHandle::serve_stream`] was given, as the connection with this number.
type Given = Box<dyn FnOnce(Shared, u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// A server running in the background; stops it when dropped.
pub struct ServerHandle {
    local_addr: SocketAddr,
    quic_addr: Option<SocketAddr>,
    sessions: Arc<SessionTable>,
    streams: mpsc::UnboundedSender<Given>,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The UDP address of the QUIC endpoint ([`Server::with_quic`]).
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic_addr
    }

    /// Serves a connection that did not come through the listener, with the framing of direct TCP: a tunnel, or a
    /// stream in memory. `local_addr` is the address that the client reached, which the server reports as its network
    /// interface, unless [`ServerConfig::network_interfaces`] has others.
    pub fn serve_stream<S>(&self, stream: S, local_addr: Option<SocketAddr>)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let given: Given = Box::new(move |shared, id| {
            Box::pin(async move {
                if let Err(error) = serve(stream, local_addr, false, shared, id, async {}).await {
                    debug!(%error, "connection ended");
                }
            })
        });
        // A server that stopped drops the stream, as it does those it has.
        let _ = self.streams.send(given);
    }

    /// Expires every session now, as if its lifetime ([`ServerConfig::session_lifetime`]) had run out: their next
    /// requests but LOGOFF, CLOSE and LOCK fail with `STATUS_NETWORK_SESSION_EXPIRED` until the client
    /// reauthenticates. For tests of reauthentication that must not depend on timing.
    pub fn expire_sessions(&self) {
        self.sessions.expire_all();
    }

    /// Replaces the interfaces `FSCTL_QUERY_NETWORK_INTERFACE_INFO` reports ([`ServerConfig::network_interfaces`]),
    /// as when the server's network interfaces change; an empty list reports the address each client reached.
    pub fn set_network_interfaces(&self, interfaces: Vec<ironsmb_pdu::network::NetworkInterfaceInfo>) {
        self.sessions.set_network_interfaces(interfaces);
    }

    /// Closes every open connection (TCP and QUIC), as a network failure would: sessions, and durable and
    /// persistent handles, stay for the clients to reclaim. For tests of reconnection.
    pub fn close_connections(&self) {
        self.sessions.close_connections();
    }

    /// Stops accepting connections and closes the open ones.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}
