//! Fixtures: the test server on an ephemeral port, and the async client's driver on Tokio.

#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "../../../ironsmb-testsuite/tests/e2e/loopback.rs"]
mod loopback;
pub(crate) mod ws;

use std::net::SocketAddr;
use std::sync::Arc;

use ironsmb_async::connector::{SspiBackend, SspiPackage};
use ironsmb_async::{Client, ClientConfig, Credentials, NoNetwork, Session, Tree};
use ironsmb_server::{EchoPipe, PipeFactory, Server, ServerConfig, ServerHandle, Share, User};
use tempfile::TempDir;

pub(crate) const USER: &str = "alice";
pub(crate) const PASSWORD: &str = "Wonderland-2026";
pub(crate) const SHARE: &str = "data";

/// A running test server, with an `echo` pipe, and the directory its `data` share exposes.
pub(crate) struct Fixture {
    pub(crate) dir: TempDir,
    handle: Option<ServerHandle>,
}

impl Fixture {
    pub(crate) async fn start() -> Self {
        Self::with_config(|config| config).await
    }

    pub(crate) async fn with_config(customize: impl FnOnce(ServerConfig) -> ServerConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let echo: PipeFactory = Arc::new(|| Box::new(EchoPipe::default()));
        let config = ServerConfig::default()
            .with_user(User::new(USER, PASSWORD))
            .with_share(Share::new(SHARE, dir.path()))
            .with_pipe("echo", echo);
        let server = Server::bind("127.0.0.1:0", customize(config)).await.unwrap();
        Self {
            dir,
            handle: Some(server.spawn()),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.handle.as_ref().map(ServerHandle::local_addr).unwrap()
    }

    /// A connection to the server in memory: that of a network has hiccups which look like failures of the client.
    pub(crate) fn connect(&self) -> tokio::io::DuplexStream {
        let (client, server) = tokio::io::duplex(1 << 20);
        self.handle.as_ref().unwrap().serve_stream(server, None);
        client
    }

    /// A client, its driver spawned on Tokio.
    pub(crate) async fn client(&self, config: ClientConfig) -> Client {
        let (client, driver) = Client::connect(ws::Compat(self.connect()), "localhost", config)
            .await
            .unwrap();
        tokio::spawn(driver);
        client
    }

    /// A client over TCP.
    pub(crate) async fn tcp_client(&self, config: ClientConfig) -> Client {
        let (stream, server) = loopback::tcp_pair(None).await;
        self.handle.as_ref().unwrap().serve_stream(server, None);
        let (client, driver) = Client::connect(ws::Compat(stream), "localhost", config).await.unwrap();
        tokio::spawn(driver);
        client
    }

    pub(crate) async fn session(&self, config: ClientConfig) -> Session {
        self.client(config)
            .await
            .authenticate(&credentials(), &NoNetwork)
            .await
            .unwrap()
    }

    pub(crate) async fn tree(&self, config: ClientConfig) -> Tree {
        self.session(config).await.tree_connect(SHARE).await.unwrap()
    }

    pub(crate) async fn shutdown(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown().await;
        }
    }
}

pub(crate) fn credentials() -> Credentials {
    let mut credentials = Credentials::new(USER, PASSWORD).with_package(SspiPackage::Ntlm);
    credentials.backend = SspiBackend::Portable;
    credentials
}

/// Deterministic test data.
pub(crate) fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1] ^ seed)
        .collect()
}
