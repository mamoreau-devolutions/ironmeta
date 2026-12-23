//! Listeners, connections and test servers in memory, for tests that are about what goes over a connection: a busy
//! machine's loopback interface may hold connections up for seconds, or lose them. Also used by the tests of
//! ironsql-async, ironsql-web and ironsql-testsuite.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use ironsql_server::{Handler, ServerConfig};
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};

/// Who listens, by port. The ports are not those of the machine.
static LISTENERS: Mutex<BTreeMap<u16, mpsc::UnboundedSender<DuplexStream>>> = Mutex::new(BTreeMap::new());

pub(crate) struct MemoryListener {
    address: SocketAddr,
    connections: mpsc::UnboundedReceiver<DuplexStream>,
}

impl MemoryListener {
    pub(crate) fn bind() -> Self {
        let (sender, connections) = mpsc::unbounded_channel();
        let mut listeners = LISTENERS.lock().unwrap();
        let port = listeners.last_key_value().map_or(1, |(port, _)| port + 1);
        listeners.insert(port, sender);
        Self {
            address: (Ipv4Addr::LOCALHOST, port).into(),
            connections,
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) async fn accept(&mut self) -> DuplexStream {
        self.connections.recv().await.expect("the sender is in LISTENERS")
    }
}

impl Drop for MemoryListener {
    fn drop(&mut self) {
        LISTENERS.lock().unwrap().remove(&self.address.port());
    }
}

/// Connects to a [`MemoryListener`].
pub(crate) fn connect(port: u16) -> io::Result<DuplexStream> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    LISTENERS
        .lock()
        .unwrap()
        .get(&port)
        .and_then(|listener| listener.send(far).ok())
        .ok_or(io::ErrorKind::ConnectionRefused)?;
    Ok(near)
}

/// `ironsql_server::Server` on a [`MemoryListener`], until dropped.
pub(crate) struct MemoryServer {
    address: SocketAddr,
    drop_connections: watch::Sender<()>,
    task: AbortHandle,
}

impl MemoryServer {
    pub(crate) fn start<H: Handler>(config: ServerConfig, handler: H) -> Self {
        let mut listener = MemoryListener::bind();
        let address = listener.address();
        let (drop_connections, dropped) = watch::channel(());
        let (config, handler) = (Arc::new(config), Arc::new(handler));
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let stream = listener.accept().await;
                let (config, handler, mut dropped) = (Arc::clone(&config), Arc::clone(&handler), dropped.clone());
                // Drops before this connection are not its own.
                dropped.mark_unchanged();
                connections.spawn(async move {
                    tokio::select! {
                        _ = ironsql_server::serve_stream(stream, &config, handler) => {}
                        _ = dropped.changed() => {}
                    }
                });
            }
        });
        Self {
            address,
            drop_connections,
            task: task.abort_handle(),
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Closes the connections at once, as a failover would. The server goes on accepting others.
    pub(crate) fn drop_connections(&self) {
        self.drop_connections.send_replace(());
    }
}

impl Drop for MemoryServer {
    fn drop(&mut self) {
        self.drop_connections();
        self.task.abort();
    }
}
