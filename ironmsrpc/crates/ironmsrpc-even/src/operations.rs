//! The operations of `eventlog` that read and those that act, for a filter such as the `Policy` of `ironmsrpc-proxy`:
//! `Policy::new().allow_operations(EVENTLOG, EVENTLOG_READS.iter().copied())` lets a client read the logs and refuses
//! the rest.
//!
//! The two lists have all the operations that the specification describes. A filter should allow what it knows rather
//! than refuse the list that acts: a server may have more operations.

/// What reads in [`EVENTLOG`](crate::EVENTLOG), with what opens and closes logs and closes event sources.
pub const EVENTLOG_READS: &[u16] = &[2, 3, 4, 5, 7, 9, 10, 14, 16, 17, 22];
/// Clear a log, back it up to a file of the server, write events, and register the source that writing needs.
pub const EVENTLOG_ACTIONS: &[u16] = &[0, 1, 8, 11, 12, 13, 15, 18, 24, 25, 26];
