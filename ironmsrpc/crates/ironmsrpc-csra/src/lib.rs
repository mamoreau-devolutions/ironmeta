#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod constants;
mod security;
#[cfg(feature = "server")]
pub mod server;
mod table;
mod view;

#[cfg(all(test, feature = "server"))]
mod tests;

#[cfg(feature = "tokio")]
pub use client::{CaAdminClient, CaView, CertificateState, CrlKind, Resubmission};
pub use constants::*;
pub use ironmsrpc_icpr as icpr;
pub use security::{CaAce, CaPermissions, CaRights, OfficerRights, RestrictedAce};
pub use table::{
    Attribute, Cell, Column, Extension, FileTime, ResultRow, RowPage, Value, ValueType, read_column_ids,
    write_column_ids,
};
pub use view::{QueryError, Restriction, Schema, SeekOperator, SortOrder, ViewQuery};
