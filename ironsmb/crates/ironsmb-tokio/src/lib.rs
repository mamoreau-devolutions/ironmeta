#![doc = include_str!("../README.md")]

mod client;
mod connection;
mod dfs;
mod error;
mod file;
#[cfg(feature = "kdc-proxy")]
pub mod kdc_proxy;
#[cfg(test)]
#[path = "../../ironsmb-testsuite/tests/e2e/loopback.rs"]
mod loopback;
mod oplock;
#[cfg(all(feature = "quic", not(target_family = "wasm")))]
pub mod quic;
mod rpc;
#[cfg(test)]
#[cfg(all(feature = "quic", feature = "kdc-proxy", not(target_family = "wasm")))]
mod test_tls;
mod transport;
mod tree;

pub use client::{ChannelRefresh, Client, INTERFACE_QUERY_PERIOD, InterfaceWatch, RawResponse, Session};
pub use dfs::{DfsResolver, ResolvedPath};
pub use error::{Error, Result};
pub use file::{DirectoryChanges, DirectoryEntry, File, Metadata};
pub use ironsmb_connector as connector;
pub use ironsmb_connector::{ClientConfig, ConnectionInfo, Credentials, EncryptionMode, SessionInfo, UncPath};
pub use ironsmb_pdu as pdu;
pub use ironsmb_pdu::network::NetworkInterfaceInfo;
pub use ironsmb_pdu::rpc::ShareInfo1;
#[cfg(feature = "kdc-proxy")]
pub use kdc_proxy::{KdcNetworkClient, KdcProxyOptions};
pub use oplock::{Break, Caching};
#[cfg(all(feature = "quic", not(target_family = "wasm")))]
pub use quic::QuicOptions;
pub use tree::{DurableHandle, OpenOptions, Tree, Watcher};

/// Connects to `\\server\share` (or `smb://server/share`), authenticates and connects to the share.
pub async fn connect_share(unc: &str, credentials: &Credentials, config: ClientConfig) -> Result<Tree> {
    let path: UncPath = unc.parse()?;
    let client = Client::connect(path.address(), &path.server, config).await?;
    let session = client.authenticate(credentials).await?;
    session.tree_connect(&path.share_path()).await
}
