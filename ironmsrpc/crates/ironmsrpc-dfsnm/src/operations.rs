//! The operations that read, for a filter such as the `Policy` of `ironmsrpc-proxy`.

/// What only reads in [`NETDFS`](crate::NETDFS): the version of the server, `NetrDfsGetInfo`, `NetrDfsEnum`,
/// `NetrDfsGetDcAddress`, `NetrDfsEnumEx` and the versions of namespaces.
pub const NETDFS_READS: &[u16] = &[0, 4, 5, 16, 21, 25];
