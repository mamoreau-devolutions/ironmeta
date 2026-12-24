#![doc = include_str!("../README.md")]

mod array;
#[cfg(feature = "tokio")]
mod client;
#[cfg(feature = "tokio")]
mod client6;
mod lease;
mod message;
mod operations;
mod option;
#[cfg(feature = "tokio")]
mod pages;
mod policy;
mod scope;
mod structures;
mod structures6;

#[cfg(test)]
mod tests;

pub use array::{MemberArray, SizedArray};
#[cfg(feature = "tokio")]
pub use client::DhcpClient;
pub use lease::{AddressState, ClientId, Host, Lease, Lease6, LeaseEnd};
pub use message::*;
pub use operations::*;
pub use option::{ClasslessRoute, OptionDefinition, OptionItem, OptionLevel, OptionLevel6, OptionSetting, option_id};
#[cfg(feature = "tokio")]
pub use pages::Pages;
pub use policy::{
    AddressFilter, FailoverRelationship, FilterList, FilterSettings, HardwarePattern, Policy, PolicyCondition,
};
pub use scope::{
    AddressRange, NewScope, NewScope6, RangeKind, Reservation, Reservation6, Scope, Scope6, ScopeStatistics,
    ScopeStatistics6, ServerSettings, ServerStatistics, ServerStatistics6, Superscope,
};
pub use structures::*;
pub use structures6::*;
