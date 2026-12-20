#![doc = include_str!("../README.md")]

mod error;
mod login;
mod objects;
mod query;

pub use error::{Error, Result};
pub use login::Login;
pub use objects::{DeleteInstance, ExecMethod, GetObject, InstanceEnum, PutInstance};
pub use query::{Page, Query, QueryEnumeration, SmartEnumeration};
