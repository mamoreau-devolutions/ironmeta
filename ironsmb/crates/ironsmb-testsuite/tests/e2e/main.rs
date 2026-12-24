//! End-to-end tests (see the crate documentation).

mod anonymous;
mod common;
mod compression;
mod copy;
#[cfg(windows)]
mod current_user;
mod dfs;
mod durable;
mod forger;
mod hostile;
mod kdc;
mod kerberos;
mod leases;
mod local;
mod locks;
mod multichannel;
mod notify;
mod quic;
mod raw;
mod reauth;
mod remote;
mod security;
mod shares;
#[cfg(windows)]
mod system_sspi;
