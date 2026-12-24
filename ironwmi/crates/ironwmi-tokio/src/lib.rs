#![doc = include_str!("../README.md")]

mod access;
mod admin;
mod backup;
#[cfg(feature = "async-calls")]
mod callback;
mod client;
mod cluster;
mod error;
mod hyperv;
mod jobs;
mod object;
mod refresher;
mod row;
mod rows;
mod scope;

#[cfg(feature = "winrm")]
pub use access::InNamespace;
pub use access::RowClient;
pub use admin::{Hive, Registry, RegistryValue, Shutdown};
pub use backup::WmiBackupRestore;
#[cfg(feature = "async-calls")]
pub use callback::{AsyncOperation, SinkEvent};
pub use client::{EventSubscription, ObjectSink, PendingCall, PendingNamespace, QueryResults, WmiClient};
pub use cluster::{ClusterMachine, ClusterNode, FailoverCluster};
pub use error::{Error, Result};
pub use hyperv::{
    Checkpoint, CheckpointKind, HyperV, MachineAction, MachineChange, MachineError, MachineSummary, MachineWatch, OFF,
    RUNNING, Thumbnail, VirtualMachine,
};
pub use ironmsrpc_tokio::connector::SspiBackend;
pub use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
pub use ironmsrpc_tokio::dcom::DcomClient;
pub use ironmsrpc_tokio::pdu::AuthLevel;
pub use ironwmi_pdu::{CimStatus, ContextValue, WbemContext};
pub use jobs::{JobStatus, Jobs, Started};
pub use object::Timeouts;
pub use refresher::Refresher;
pub use row::{Row, RowValue};
pub use scope::{Contextual, WithContext, new_context};
pub use {ironwmi_connector as connector, ironwmi_pdu as pdu, ironwmi_wmio as wmio};

#[cfg(feature = "winrm-credssp")]
mod credssp;
mod kdc;
pub use kdc::KdcProxyConfig;
#[cfg(feature = "winrm")]
mod http_proxy;
#[cfg(feature = "winrm")]
mod query;
#[cfg(feature = "winrm")]
pub use http_proxy::HttpProxy;
#[cfg(feature = "winrm")]
pub use query::{WmiQueryClient, WmiTransport};
#[cfg(feature = "winrm")]
pub mod winrm;
#[cfg(feature = "winrm")]
pub use ironwmi_wsman as wsman;
#[cfg(feature = "winrm-tls")]
pub use winrm::identify_https;
#[cfg(feature = "winrm")]
pub use winrm::{Dial, DialFuture, UpstreamStream, WinRmClient, WinRmConnector, WinRmSubscription, identify};
