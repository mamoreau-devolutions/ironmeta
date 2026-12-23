//! The operations of `winreg` that read and those that act, for a filter such as the `Policy` of `ironmsrpc-proxy`:
//! `Policy::new().allow_operations(WINREG, WINREG_READS.iter().copied())` lets a client look at the registry and
//! refuses the rest.
//!
//! The two lists have all the operations that the specifications describe. The ones that open and close handles are
//! with those that read, for reading needs them. A filter should allow what it knows rather than refuse the list that
//! acts: a server may have more operations.

/// What reads in [`WINREG`](crate::WINREG).
pub const WINREG_READS: &[u16] = &[0, 1, 2, 3, 4, 5, 9, 10, 12, 15, 16, 17, 26, 27, 29, 32, 33, 34];
/// Create (which also opens a key that exists), delete, set, flush, load, unload, replace, restore, save to a file of
/// the server, and the shutdown and its abort that [MS-RSP] has here (24, 25, 30).
///
/// [MS-RSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rsp/
pub const WINREG_ACTIONS: &[u16] = &[6, 7, 8, 11, 13, 18, 19, 20, 21, 22, 23, 24, 25, 30, 31, 35];
