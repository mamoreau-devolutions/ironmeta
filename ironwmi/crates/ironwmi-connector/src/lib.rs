#![doc = include_str!("../README.md")]

mod error;
mod login;
mod query;

pub use error::{Error, Result};
pub use login::Login;
pub use query::{Page, Query, QueryEnumeration};
