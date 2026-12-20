#![doc = include_str!("../README.md")]

mod client;
mod config;
mod error;
mod negotiate;
mod packet;

pub use client::{ChannelId, ClientConnector, Event};
pub use config::{Algorithms, AuthMethodKind, Config, Credentials, HostKeyPolicy};
pub use error::{ConnectorError, ConnectorResult};
pub use ironssh_crypto::UserKey;
pub use negotiate::NegotiatedAlgorithms;
