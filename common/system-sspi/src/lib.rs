#![cfg(windows)]
#![doc = include_str!("../README.md")]
#![expect(unsafe_code, reason = "calls into secur32.dll")]

mod buffer;
mod context;
mod credentials;
mod error;
mod kdc_proxy;
#[cfg(test)]
#[path = "../tests/server/mod.rs"]
#[expect(dead_code, reason = "the tests of the public interface use the rest")]
mod server;
mod user;

pub use buffer::{Buffer, Lengths};
pub use context::{Attributes, Context, Options, Protection, Sizes, Step};
pub use credentials::{Identity, Package};
pub use error::Error;
pub use kdc_proxy::KdcProxy;
pub use user::{CurrentUser, Impersonation};
