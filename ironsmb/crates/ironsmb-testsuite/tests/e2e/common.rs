//! Fixtures: a test server on an ephemeral port backed by a temporary directory.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Once;

use ironsmb_server::{Server, ServerConfig, ServerHandle, Share, User};
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{Client, ClientConfig, Credentials, Session, Tree};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::task::JoinHandle;

/// The longest a test waits for something that must happen. Generous, so that a loaded machine (CI, other
/// builds) slows the tests down without failing them; it only bounds a hang.
pub(crate) const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

/// Well under the test server's oplock break timeout (35 s): an open that waited for an unanswered break took at
/// least that long, one whose break was acknowledged takes far less, even on a loaded machine.
pub(crate) const ACKNOWLEDGED: std::time::Duration = std::time::Duration::from_secs(20);

/// `config` with a request timeout of [`PATIENCE`] (unless it has one), which the connections made from it later
/// (channels, reconnections) keep: a request the server never answers fails the test instead of hanging it.
pub(crate) fn patient(mut config: ClientConfig) -> ClientConfig {
    config.request_timeout.get_or_insert(PATIENCE);
    config
}

/// An address where connections are closed at once, as with a server that is down. The test keeps the port while
/// it runs: a port freed for the purpose could be taken by another process meanwhile (tests running in parallel),
/// whose listener would then get connections meant for nobody.
pub(crate) async fn refusing_addr() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    addr
}

pub(crate) const USER: &str = "alice";
pub(crate) const PASSWORD: &str = "Wonderland-2026";
pub(crate) const SHARE: &str = "data";

pub(crate) fn init_tracing() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

/// A running test server and the directory its `data` share exposes.
pub(crate) struct Fixture {
    dir: TempDir,
    handle: Option<ServerHandle>,
}

impl Fixture {
    pub(crate) async fn start() -> Self {
        Self::with_config(|config| config).await
    }

    /// Starts a server whose configuration (one user, one share) `customize` adjusts.
    pub(crate) async fn with_config(customize: impl FnOnce(ServerConfig) -> ServerConfig) -> Self {
        init_tracing();
        let dir = tempfile::tempdir().expect("temporary directory");
        let mut config = ServerConfig::default()
            .with_user(User::new(USER, PASSWORD))
            .with_share(Share::new(SHARE, dir.path()));
        // Longer than any test runs, however slow the machine: the tests of the limit set their own.
        config.login_timeout = std::time::Duration::from_secs(3600);
        let server = Server::bind("127.0.0.1:0", customize(config)).await.expect("bind");
        Self {
            dir,
            handle: Some(server.spawn()),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.handle
            .as_ref()
            .map(ServerHandle::local_addr)
            .expect("server running")
    }

    /// A connection to the server in memory: that of a network has hiccups which look like failures of the server or
    /// the client. The tests of what needs addresses use [`Fixture::addr`].
    pub(crate) fn connect(&self) -> DuplexStream {
        let (client, server) = tokio::io::duplex(1 << 20);
        let handle = self.handle.as_ref().expect("server running");
        handle.serve_stream(server, Some(handle.local_addr()));
        client
    }

    /// Expires every session of the server now (see `ServerHandle::expire_sessions`).
    pub(crate) fn expire_sessions(&self) {
        self.handle.as_ref().expect("server running").expire_sessions();
    }

    /// Closes the connections of the server (see `ServerHandle::close_connections`).
    pub(crate) fn close_connections(&self) {
        self.handle.as_ref().expect("server running").close_connections();
    }

    /// Serves another connection in memory.
    pub(crate) fn serve(&self, stream: DuplexStream) {
        self.handle.as_ref().expect("server running").serve_stream(stream, None);
    }

    pub(crate) fn set_network_interfaces(&self, interfaces: Vec<ironsmb_tokio::NetworkInterfaceInfo>) {
        self.handle
            .as_ref()
            .expect("server running")
            .set_network_interfaces(interfaces);
    }

    pub(crate) fn root(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    pub(crate) async fn client(&self, config: ClientConfig) -> Client {
        let client = Client::connect_stream(self.connect(), "localhost", patient(config))
            .await
            .expect("connect");
        client.set_request_timeout(Some(PATIENCE));
        client
    }

    /// A client over TCP.
    pub(crate) async fn tcp_client(&self, config: ClientConfig) -> Client {
        let client = Client::connect(self.addr(), "localhost", patient(config))
            .await
            .expect("connect");
        // A request the server never answers fails the test instead of hanging it.
        client.set_request_timeout(Some(PATIENCE));
        client
    }

    /// A client whose connection the test can cut, as a network failure would.
    pub(crate) async fn severable_client(&self, config: ClientConfig) -> (Client, Severable) {
        severable_client(self.connect(), "localhost", config).await
    }

    pub(crate) async fn session(&self, config: ClientConfig) -> Session {
        self.client(config)
            .await
            .authenticate(&credentials())
            .await
            .expect("authenticate")
    }

    pub(crate) async fn tree(&self, config: ClientConfig) -> Tree {
        self.tree_named(config, SHARE).await
    }

    pub(crate) async fn tree_named(&self, config: ClientConfig, share: &str) -> Tree {
        self.session(config)
            .await
            .tree_connect(share)
            .await
            .expect("tree connect")
    }

    pub(crate) async fn shutdown(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown().await;
        }
    }
}

pub(crate) fn credentials() -> Credentials {
    credentials_for(USER, PASSWORD)
}

pub(crate) fn credentials_for(user: &str, password: &str) -> Credentials {
    let mut credentials = Credentials::new(user, password).with_package(SspiPackage::Ntlm);
    credentials.backend = SspiBackend::Portable;
    credentials
}

/// Deterministic test data.
pub(crate) fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1] ^ seed)
        .collect()
}

/// Connects a client through a relay that [`Severable::sever`] cuts.
pub(crate) async fn severable_client(
    mut server: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    server_name: &str,
    config: ClientConfig,
) -> (Client, Severable) {
    let (client_end, mut relay_end) = tokio::io::duplex(1 << 20);
    let (half_tx, mut half_rx) = tokio::sync::oneshot::channel::<()>();
    let relay = tokio::spawn(async move {
        let half = tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut relay_end, &mut server) => false,
            Ok(()) = &mut half_rx => true,
        };
        if half {
            // The client's end goes; the server's stays, silent.
            drop(relay_end);
            std::future::pending::<()>().await;
        }
    });
    let client = Client::connect_stream(client_end, server_name, patient(config))
        .await
        .expect("connect");
    (
        client,
        Severable {
            relay,
            half: Some(half_tx),
        },
    )
}

/// The relay of a [`severable_client`].
pub(crate) struct Severable {
    relay: JoinHandle<()>,
    half: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Severable {
    /// Drops both ends of the connection without a word to the server.
    pub(crate) fn sever(self) {
        self.relay.abort();
    }

    /// Drops the client's end only: to the server, the connection looks alive (half-open) until the returned
    /// guard is dropped.
    pub(crate) fn sever_client_side(mut self) -> HalfOpen {
        if let Some(half) = self.half.take() {
            let _ = half.send(());
        }
        HalfOpen(self.relay)
    }
}

/// The server's end of a half-open connection (see [`Severable::sever_client_side`]).
pub(crate) struct HalfOpen(JoinHandle<()>);

impl Drop for HalfOpen {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The client's end of a relay to `server`, and the command of each request that goes through it, told before the
/// server has it.
pub(crate) fn commands_relay(server: DuplexStream) -> (DuplexStream, tokio::sync::mpsc::UnboundedReceiver<u16>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (end, client) = tokio::io::duplex(1 << 20);
    let (seen, commands) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (mut from_client, mut to_client) = tokio::io::split(client);
        let (mut from_server, mut to_server) = tokio::io::split(server);
        tokio::spawn(async move { tokio::io::copy(&mut from_server, &mut to_client).await });
        let mut prefix = [0u8; 4];
        while from_client.read_exact(&mut prefix).await.is_ok() {
            let mut frame = vec![0u8; ironsmb_tokio::pdu::transport_frame_len(prefix).expect("length")];
            if from_client.read_exact(&mut frame).await.is_err() {
                return;
            }
            let _ = seen.send(u16::from_le_bytes([frame[12], frame[13]]));
            let framed = ironsmb_tokio::pdu::transport_frame(&frame).expect("frame");
            if to_server.write_all(&framed).await.is_err() {
                return;
            }
        }
    });
    (end, commands)
}
