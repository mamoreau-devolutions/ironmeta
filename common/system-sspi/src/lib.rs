#![cfg(windows)]
#![doc = include_str!("../README.md")]
#![expect(unsafe_code, reason = "calls into secur32.dll")]

mod buffer;
mod context;
mod credentials;
mod error;
mod user;

pub use buffer::{Buffer, Lengths};
pub use context::{Attributes, Context, Options, Protection, Sizes, Step};
pub use credentials::{Identity, Package};
pub use error::Error;
pub use user::{CurrentUser, Impersonation};
