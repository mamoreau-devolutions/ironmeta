#![doc = include_str!("../README.md")]

mod auth;
mod directory;
mod dn;
mod matching;
mod server;

pub use directory::{Directory, Entry};
pub use server::{ACCOUNT_ATTRIBUTE, CERTIFICATE_ATTRIBUTE, PASSWORD_ATTRIBUTE, Server, ServerConfig};
