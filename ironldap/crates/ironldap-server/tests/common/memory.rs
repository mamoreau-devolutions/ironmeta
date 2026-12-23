//! Connections in memory, by port, in place of loopback TCP: a loaded machine drops those.

use std::collections::HashMap;
use std::io;
use std::sync::{LazyLock, Mutex};

use ironldap_tokio::{ClientConfig, Connector};
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

/// What is sent and not yet read, as in the buffers of a socket.
const BUFFER: usize = 64 * 1024;

type Backlog = mpsc::UnboundedSender<DuplexStream>;

static PORTS: LazyLock<Mutex<HashMap<u16, Backlog>>> = LazyLock::new(Mutex::default);

/// Accepts the connections to a port of its own, until dropped.
pub(crate) struct Listener {
    port: u16,
    backlog: mpsc::UnboundedReceiver<DuplexStream>,
}

impl Listener {
    pub(crate) fn bind() -> Self {
        let (sender, backlog) = mpsc::unbounded_channel();
        let mut ports = PORTS.lock().unwrap();
        let port = (1..).find(|port| !ports.contains_key(port)).unwrap();
        ports.insert(port, sender);
        Self { port, backlog }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) async fn accept(&mut self) -> DuplexStream {
        self.backlog
            .recv()
            .await
            .expect("the port keeps the sender of its listener")
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The port is not used again, so that a late connection does not reach another test.
        self.backlog.close();
    }
}

/// Connects to the listener of a port; refused without one.
pub(crate) fn connect(port: u16) -> io::Result<DuplexStream> {
    let (stream, end) = tokio::io::duplex(BUFFER);
    let ports = PORTS.lock().unwrap();
    match ports.get(&port).map(|backlog| backlog.send(end)) {
        Some(Ok(())) => Ok(stream),
        _ => Err(io::ErrorKind::ConnectionRefused.into()),
    }
}

/// The configuration of a client of a port.
pub(crate) fn client_config(port: u16) -> ClientConfig {
    let mut config = ClientConfig::new("127.0.0.1").with_port(port);
    config.connector = Some(Connector::new(|_, port| async move { connect(port) }));
    config
}
