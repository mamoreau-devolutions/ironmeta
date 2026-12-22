#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod rcm;
mod stubs;
mod winstation;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use client::{RemoteConnectionClient, SessionDetails, TerminalServicesClient, WinStationClient};
pub use rcm::*;
pub use stubs::*;
pub use winstation::*;
