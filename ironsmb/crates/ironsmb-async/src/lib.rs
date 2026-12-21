#![doc = include_str!("../README.md")]
//!
//! [`Connection`]: crate::Connection
//! [`Driver`]: crate::Driver
//! [`AsyncNetworkClient`]: crate::AsyncNetworkClient
//! [`NoNetwork`]: crate::NoNetwork
//! [`File`]: crate::File
//! [`Pipe`]: crate::Pipe

mod client;
mod connection;
mod error;
mod file;
mod pipe;
mod tree;

use core::future::Future;
use core::pin::pin;

pub use client::{Client, Session};
pub use connection::{Connection, Driver, LocalDriver, read_frame, write_frame};
pub use error::{Error, Result};
pub use file::File;
use futures_util::future::{Either, select};
use futures_util::io::{AsyncRead, AsyncWrite};
pub use ironsmb_connector as connector;
pub use ironsmb_connector::{
    AsyncNetworkClient, ClientConfig, ConnectionInfo, Credentials, DirectoryChanges, EncryptionMode, Metadata,
    NoNetwork, OpenOptions, SessionInfo, UncPath,
};
pub use ironsmb_pdu as pdu;
pub use ironsmb_pdu::fscc::DirectoryEntry;
pub use pipe::Pipe;
pub use tree::Tree;

/// Negotiates while running `driver`, and hands the driver back for the caller to run from then on.
async fn negotiate_driving<D>(
    connection: Connection,
    driver: D,
    server_name: &str,
    config: ClientConfig,
) -> Result<(Client, D)>
where
    D: Future<Output = std::io::Result<()>> + Unpin,
{
    let negotiate = pin!(Client::negotiate(connection, server_name, config));
    match select(negotiate, driver).await {
        Either::Left((client, driver)) => Ok((client?, driver)),
        Either::Right((result, _)) => Err(match result {
            Ok(()) => Error::Closed(String::from("the connection closed during negotiation")),
            Err(e) => Error::Io(e),
        }),
    }
}

impl Client {
    /// Negotiates over `stream` (TCP to port 445, or a gateway's byte pipe), and returns the client with its
    /// [`Driver`], which the caller must run from then on (spawn it on any executor).
    pub async fn connect<S>(stream: S, server_name: &str, config: ClientConfig) -> Result<(Self, Driver)>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (connection, driver) = Connection::new(stream);
        negotiate_driving(connection, driver, server_name, config).await
    }

    /// [`Client::connect`] for a stream that is not `Send`, such as a browser WebSocket.
    pub async fn connect_local<S>(stream: S, server_name: &str, config: ClientConfig) -> Result<(Self, LocalDriver)>
    where
        S: AsyncRead + AsyncWrite + 'static,
    {
        let (connection, driver) = Connection::new_local(stream);
        negotiate_driving(connection, driver, server_name, config).await
    }
}
