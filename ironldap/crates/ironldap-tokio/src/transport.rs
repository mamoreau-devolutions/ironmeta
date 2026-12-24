//! How connections to the server are opened.

use core::fmt;
use core::future::Future;
use core::net::SocketAddr;
use core::pin::Pin;
use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream};

use crate::ClientConfig;

/// A byte stream of any kind.
pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

pub(crate) type BoxedStream = Box<dyn Stream>;

type Connecting = Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>>;

/// Opens connections in place of TCP: through a tunnel or a gateway. Unlike
/// [`Client::connect_over`](crate::Client::connect_over), which takes one stream, it serves whatever opens several
/// connections: failover ([`DomainControllerLocator`](crate::DomainControllerLocator)), referrals and proxies.
#[derive(Clone)]
pub struct Connector(Arc<dyn Fn(String, u16) -> Connecting + Send + Sync>);

impl Connector {
    /// `connect` opens a stream to a host and a port.
    pub fn new<F, C, S>(connect: F) -> Self
    where
        F: Fn(String, u16) -> C + Send + Sync + 'static,
        C: Future<Output = io::Result<S>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self(Arc::new(move |host, port| {
            let connecting = connect(host, port);
            Box::pin(async move { Ok(Box::new(connecting.await?) as BoxedStream) })
        }))
    }

    pub(crate) async fn connect(&self, host: &str, port: u16) -> io::Result<BoxedStream> {
        (self.0)(host.to_owned(), port).await
    }
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Connector")
    }
}

/// The transport to the server of `config`, before any TLS.
pub(crate) async fn open(config: &ClientConfig) -> io::Result<BoxedStream> {
    open_to(config.connector.as_ref(), &config.host, config.port()).await
}

pub(crate) async fn open_to(connector: Option<&Connector>, host: &str, port: u16) -> io::Result<BoxedStream> {
    match connector {
        Some(connector) => connector.connect(host, port).await,
        None => {
            let tcp = connect_tcp(host, port).await?;
            tcp.set_nodelay(true)?;
            Ok(Box::new(tcp))
        }
    }
}

/// Connects to the first address of `host` that answers.
async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = None;
    for address in tokio::net::lookup_host((host, port)).await? {
        let connecting = async { probing_socket(address)?.connect(address).await };
        match connecting.await {
            Ok(tcp) => return Ok(tcp),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the host has no address")))
}

/// A socket that probes a server that stays silent: one that goes without a word (power, network) sends nothing that
/// ends the connection, and a search that may stay quiet, such as a change notification search, would wait forever. The
/// system says when it probes: after two hours, unless told otherwise.
fn probing_socket(address: SocketAddr) -> io::Result<TcpSocket> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_keepalive(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sockets_probe_a_silent_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert!(probing_socket(address).unwrap().keepalive().unwrap());
        connect_tcp("127.0.0.1", address.port()).await.unwrap();
    }
}
