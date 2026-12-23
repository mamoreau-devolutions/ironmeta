//! The operations of `srvsvc` that read and those that act, for a filter such as the `Policy` of `ironmsrpc-proxy`:
//! `Policy::new().allow_operations(SRVSVC, SRVSVC_READS.iter().copied())` lets a client look at the shares and refuses
//! the rest.
//!
//! The two lists have all the operations that the specification describes. A filter should allow what it knows rather
//! than refuse the list that acts: a server may have more operations.

/// What reads in [`SRVSVC`](crate::SRVSVC), also the checks and conversions of names and paths.
pub const SRVSVC_READS: &[u16] = &[
    8, 9, 10, 12, 15, 16, 20, 21, 23, 24, 26, 28, 30, 31, 32, 33, 34, 35, 36, 39, 43, 55,
];
/// Shares, aliases and transports to add, change and delete, files and sessions to close, the settings of the server,
/// the security of a file, and the parts of DFS on the server.
pub const SRVSVC_ACTIONS: &[u16] = &[
    11, 13, 14, 17, 18, 19, 22, 25, 27, 37, 38, 40, 41, 44, 45, 46, 48, 49, 50, 51, 52, 53, 54, 56, 57,
];
