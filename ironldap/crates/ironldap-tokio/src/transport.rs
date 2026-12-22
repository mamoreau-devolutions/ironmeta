//! How connections to the server are opened.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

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
            let tcp = TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            Ok(Box::new(tcp))
        }
    }
}
