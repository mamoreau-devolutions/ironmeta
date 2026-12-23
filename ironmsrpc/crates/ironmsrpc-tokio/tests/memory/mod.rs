//! Connections in memory between the parts of a test, which find each other by address as they would on a network. The
//! loopback interface of a loaded machine can delay a connection for seconds, or drop it: only tests of the sockets
//! themselves should depend on it.

#![allow(dead_code, clippy::unwrap_used)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};

use ironmsrpc_server::Server;
use tokio::io::DuplexStream;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

/// The host of every address in memory: one for documentation, that no machine has.
pub(crate) const HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

const BUFFER: usize = 64 * 1024;

/// Who listens at each port.
static LISTENERS: LazyLock<Mutex<HashMap<u16, Option<UnboundedSender<DuplexStream>>>>> = LazyLock::new(Mutex::default);

/// An address of its own, where nobody listens yet.
pub(crate) fn address() -> SocketAddr {
    let mut listeners = LISTENERS.lock().unwrap();
    let port = u16::try_from(1 + listeners.len()).unwrap();
    listeners.insert(port, None);
    SocketAddr::new(HOST, port)
}

/// Runs `serve` for each connection to `address`, on a task of its own.
pub(crate) fn listen<F, Fut>(address: SocketAddr, serve: F)
where
    F: Fn(DuplexStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (listener, mut accepted) = unbounded_channel();
    LISTENERS.lock().unwrap().insert(address.port(), Some(listener));
    tokio::spawn(async move {
        while let Some(stream) = accepted.recv().await {
            tokio::spawn(serve(stream));
        }
    });
}

/// [`listen`] at an address of its own.
pub(crate) fn serve<F, Fut>(serve: F) -> SocketAddr
where
    F: Fn(DuplexStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let address = address();
    listen(address, serve);
    address
}

/// Runs `server` at an address of its own.
pub(crate) fn start(server: Server) -> SocketAddr {
    let address = address();
    start_at(address, server);
    address
}

/// Runs `server` at `address`.
pub(crate) fn start_at(address: SocketAddr, server: Server) {
    listen(address, move |stream| {
        let server = server.clone();
        async move {
            if let Err(error) = server.serve_stream(stream).await {
                tracing::debug!(%error, "connection ended");
            }
        }
    });
}

/// Connects to whoever listens at `address`.
pub(crate) fn connect(address: SocketAddr) -> io::Result<DuplexStream> {
    let (client, server) = tokio::io::duplex(BUFFER);
    let listeners = LISTENERS.lock().unwrap();
    match listeners.get(&address.port()) {
        Some(Some(listener)) if address.ip() == HOST && listener.send(server).is_ok() => Ok(client),
        _ => Err(io::ErrorKind::ConnectionRefused.into()),
    }
}
