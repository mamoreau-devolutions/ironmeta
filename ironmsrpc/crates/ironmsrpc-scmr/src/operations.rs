//! The operations of `svcctl` that read and those that act, for a filter such as the `Policy` of `ironmsrpc-proxy`:
//! `Policy::new().allow_operations(SVCCTL, SVCCTL_READS.iter().copied())` lets a client look at the services and
//! refuses the rest.
//!
//! The two lists have all the operations that the specification describes. The ones that open and close handles and
//! those that wait are with those that read, for reading needs them. A filter should allow what it knows rather than
//! refuse the list that acts: a server may have more operations.

/// What reads in [`SVCCTL`](crate::SVCCTL).
pub const SVCCTL_READS: &[u16] = &[
    0, 4, 6, 13, 14, 15, 16, 17, 18, 20, 21, 25, 26, 27, 28, 29, 30, 32, 33, 35, 38, 39, 40, 41, 42, 47, 48, 49, 56, 64,
];
/// Create, change, delete, start, control (with the control that only asks for the status), set a status or a security
/// descriptor, lock, unlock.
pub const SVCCTL_ACTIONS: &[u16] = &[1, 2, 3, 5, 7, 8, 9, 11, 12, 19, 23, 24, 31, 36, 37, 44, 45, 50, 51, 60];
