#![doc = include_str!("../README.md")]

pub mod browser;
mod bulk;
mod client;
mod clock;
mod dns;
mod entra;
mod error;
mod interfaces;
mod kdc_proxy;
mod mars;
mod net;
mod params;
mod pipe;
mod pool;
mod prepared;
mod raw;
mod row;
mod stream;
#[cfg(feature = "test-connector")]
#[doc(hidden)]
pub mod testing;
mod transport;

pub use bulk::{BulkInsert, BulkOptions, SortOrder, quote_name};
pub use client::Client;
#[cfg(feature = "entra-flows")]
pub use entra::{BuiltinTokenProvider, ClientCertificate, DeviceCode, DeviceCodeCallback, WorkloadIdentity};
pub use entra::{EntraAuthenticator, EntraTokenProvider};
pub use error::{Error, Result};
pub use ironsql_connector::certificate::{CertificateValidation, UntrustedCertificate};
pub use ironsql_connector::entra::{AccessToken, AuthenticationParameters, EntraCredentials, EntraMethod};
pub use ironsql_connector::{
    ApplicationIntent, Config, ConnectionResult, Credentials, EncryptionMode, Features, NegotiatedEncryption,
    SspiBackend, SspiCredentials, SspiPackage,
};
pub use ironsql_pdu::headers::QueryNotification;
pub use ironsql_pdu::rpc::{ParamStatus, ParamValue, ProcId, RpcCall, RpcParam, RpcProc};
pub use ironsql_pdu::tm::IsolationLevel;
pub use ironsql_pdu::token::{ColumnMetadata, FedAuthInfo, ReturnValue, ServerMessage};
pub use ironsql_pdu::tvp::{TableValuedParameter, TvpColumn};
pub use ironsql_pdu::types::{
    Date, DateTime, DateTime2, DateTimeOffset, Decimal, Guid, Money, SmallDateTime, SqlValue, Time, TypeInfo,
    TypeLength, Vector,
};
pub use params::{ToSql, Typed};
pub use pool::{Pool, PoolOptions, PoolStatus, PooledClient};
pub use prepared::Statement;
pub use raw::RawConnection;
pub use row::{ColumnIndex, FromSql, Row, ValueError};
pub use stream::{DoneInfo, ExecuteResult, ProcedureOutput, QueryItem, QueryStream};
pub use transport::Stream;
pub use {ironsql_connector as connector, ironsql_pdu as pdu};
