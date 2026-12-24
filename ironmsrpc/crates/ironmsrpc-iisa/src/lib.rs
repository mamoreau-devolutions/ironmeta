#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod admin;
mod constants;
#[cfg(feature = "tokio")]
mod objects;
#[cfg(feature = "server")]
pub mod server;
mod value;

#[cfg(feature = "tokio")]
pub use admin::{
    ApplicationPool, IdentityPlace, IdentityUse, IisAdmin, PoolIdentity, RunState, Site, VirtualDirectory,
};
pub use constants::*;
#[cfg(feature = "tokio")]
pub use objects::{AdminManager, Element, ElementCollection, Method, Property};
pub use value::{Value, read_bstr, write_bstr};
