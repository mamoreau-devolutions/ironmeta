#![doc = include_str!("../README.md")]

mod client;
pub mod digest;
mod error;
pub mod http;
pub mod security;
pub mod websocket;

pub use client::{HTTP_PORT, HTTPS_PORT, Subscription, Target, WinRmClient, identify, new_message_id, split_host};
pub use error::{Error, HttpError, Result, status_error, wsman_hresult};
pub use ironmsrpc_connector::{AuthPackage, Credentials, sspi};
pub use ironwmi_wsman as wsman;
pub use security::{Blocking, HttpSecurity, KdcSender, NoKdc, certificate_hash};
