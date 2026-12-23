//! The operations of `IEventService` that read and those that act, for a filter such as the `Policy` of
//! `ironmsrpc-proxy`: `Policy::new().allow_operations(EVENT_SERVICE, EVENT_SERVICE_READS.iter().copied())` lets a
//! client read the logs and refuses the rest.
//!
//! The two lists have all the operations that the specification describes. A filter should allow what it knows rather
//! than refuse the list that acts: a server may have more operations.

/// What reads in [`EVENT_SERVICE`](crate::EVENT_SERVICE), with subscriptions, cancelling and what closes handles. The
/// control handle (4) alone does nothing.
pub const EVENT_SERVICE_READS: &[u16] = &[
    0, 1, 2, 3, 4, 5, 9, 10, 11, 12, 13, 14, 17, 18, 19, 20, 22, 23, 24, 25, 26, 27, 28,
];
/// Clear a log, export it to a file of the server, add messages to one, and change the configuration of channels.
pub const EVENT_SERVICE_ACTIONS: &[u16] = &[6, 7, 8, 15, 16, 21];
