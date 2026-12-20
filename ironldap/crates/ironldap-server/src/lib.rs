#![doc = include_str!("../README.md")]

mod directory;
mod dn;
mod matching;
mod server;

pub use directory::{Directory, Entry};
pub use server::{PASSWORD_ATTRIBUTE, Server, ServerConfig};
