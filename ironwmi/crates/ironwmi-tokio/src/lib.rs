#![doc = include_str!("../README.md")]

mod client;
mod error;

pub use client::{EventSubscription, PendingCall, QueryResults, WmiClient};
pub use error::{Error, Result};
pub use ironmsrpc_tokio::connector::{AuthPackage, Credentials};
pub use ironmsrpc_tokio::dcom::DcomClient;
pub use ironwmi_pdu::{ContextValue, WbemContext};
pub use {ironwmi_connector as connector, ironwmi_pdu as pdu, ironwmi_wmio as wmio};

#[cfg(feature = "winrm-credssp")]
mod credssp;
#[cfg(feature = "winrm")]
mod http_auth;
#[cfg(feature = "winrm")]
mod kdc;
#[cfg(feature = "winrm")]
pub use kdc::KdcProxyConfig;
#[cfg(feature = "winrm")]
pub mod winrm;
#[cfg(feature = "winrm")]
pub use ironwmi_wsman as wsman;
#[cfg(feature = "winrm-tls")]
pub use winrm::identify_https;
#[cfg(feature = "winrm")]
pub use winrm::{WinRmClient, WinRmConnector, WinRmSubscription, identify};
