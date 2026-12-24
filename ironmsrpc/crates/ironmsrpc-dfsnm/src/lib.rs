#![doc = include_str!("../README.md")]

mod change;
#[cfg(feature = "tokio")]
mod client;
mod entry;
mod message;
mod operations;
#[cfg(feature = "tokio")]
mod pages;
mod structures;

#[cfg(test)]
mod tests;

pub use change::{Change, PropertyChange, Settings, TargetChange};
#[cfg(feature = "tokio")]
pub use client::DfsClient;
pub use entry::{Detail, Entry, NamespaceKind, PriorityClass, Root, Target, TargetPriority, VolumeState};
pub use message::*;
pub use operations::*;
#[cfg(feature = "tokio")]
pub use pages::Pages;
pub use structures::*;
