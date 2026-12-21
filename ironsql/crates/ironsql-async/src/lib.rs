#![doc = include_str!("../README.md")]

mod bulk;
mod client;
mod error;
mod framed;
mod mars;
mod pool;
mod prepared;
mod tls;
mod transport;

pub use bulk::BulkInsert;
pub use client::{
    Client, ConnectOptions, DetachedStream, QueryItem, QueryStream, Reconnector, ResultSet, Results, TokenSource,
};
pub use error::{Error, Result};
pub use framed::PreloginFramed;
pub use ironsql_connector::bulk::{BulkOptions, SortOrder, quote_name};
pub use ironsql_connector::entra::{AuthenticationParameters, EntraCredentials, EntraMethod};
pub use ironsql_connector::network::{AsyncNetworkClient, LocalBoxFuture};
pub use ironsql_connector::{
    Config, ConnectionResult, Credentials, EncryptionMode, NegotiatedEncryption, SspiCredentials, SspiPackage,
};
pub use ironsql_pdu::headers::QueryNotification;
pub use ironsql_pdu::params::{ToSql, Typed};
pub use ironsql_pdu::row::{ColumnIndex, FromSql, Row, ValueError};
pub use ironsql_pdu::rpc::{ProcId, RpcCall, RpcParam, RpcProc};
pub use ironsql_pdu::tm::IsolationLevel;
pub use ironsql_pdu::types::SqlValue;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use pool::instant_clock;
pub use pool::{Clock, Pool, PoolOptions, PoolStatus, PooledClient};
pub use prepared::Statement;
#[cfg(feature = "rustls")]
pub use tls::RustlsConnector;
pub use tls::{TlsConnector, TlsOptions, TlsStream};
pub use transport::{BoxStream, Stream};
pub use {ironsql_connector as connector, ironsql_pdu as pdu};
