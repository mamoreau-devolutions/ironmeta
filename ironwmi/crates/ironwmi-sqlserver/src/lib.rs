#![doc = include_str!("../README.md")]

mod client;
mod error;
mod model;
mod request;

pub use client::ManagedComputer;
pub use error::{Error, Result};
pub use ironwmi_tokio::{Credentials, DcomClient, WinRmConnector, WmiTransport};
pub use model::{
    AdvancedProperties, AdvancedProperty, Alias, ClientProtocol, FilestreamLevel, FilestreamSettings, HadrSettings,
    IpAddress, PropertyKind, PropertyOwner, PropertyValue, ProtocolProperty, ServerInstance, ServerProtocol, Service,
    ServiceState, ServiceType, StartMode,
};
