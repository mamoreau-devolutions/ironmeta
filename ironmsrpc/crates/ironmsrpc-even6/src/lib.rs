#![doc = include_str!("../README.md")]

mod binxml;
#[cfg(feature = "tokio")]
mod client;
mod event;
mod operations;
mod stubs;
mod variant;

#[cfg(test)]
mod tests;

pub use binxml::{XmlElement, XmlNode, parse_binxml};
#[cfg(feature = "tokio")]
pub use client::{
    ChannelConfig, ChannelInfo, EventServiceClient, LogInformation, LogQuery, Publisher, PublisherProperties,
};
pub use event::{EventDescriptor, EventSystem, event_values};
pub use operations::*;
pub use stubs::*;
pub use variant::Variant;
