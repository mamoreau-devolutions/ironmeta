//! The operations of `winspool` that read and those that act, for a filter such as the `Policy` of `ironmsrpc-proxy`:
//! `Policy::new().allow_operations(SPOOLSS, SPOOLSS_READS.iter().copied())` lets a client read the printers and refuses
//! the rest.
//!
//! The two lists have all the operations that the specification describes. A filter should allow what it knows rather
//! than refuse the list that acts: a server may have more operations.

/// What reads in [`SPOOLSS`](crate::SPOOLSS), with what opens and closes printers.
pub const SPOOLSS_READS: &[u16] = &[
    0, 1, 3, 4, 8, 10, 11, 12, 15, 16, 26, 28, 29, 32, 34, 35, 36, 40, 42, 51, 53, 69, 72, 78, 79, 80, 87, 102, 104,
    110, 113, 120, 122,
];
/// Print, control jobs and printers, and change printers, drivers, ports, forms, monitors and print processors.
///
/// The change notifications (56 to 67) are here: they have the server connect to a computer that the client names,
/// which can be used to steal the authentication of the server. So is `RpcReadPrinter` (22), which gives the contents
/// of documents.
pub const SPOOLSS_ACTIONS: &[u16] = &[
    2, 5, 6, 7, 9, 13, 14, 17, 18, 19, 20, 21, 22, 23, 24, 25, 27, 30, 31, 33, 39, 41, 46, 47, 48, 52, 56, 58, 59, 60,
    61, 62, 65, 66, 67, 70, 71, 73, 77, 81, 82, 84, 85, 86, 88, 89, 96, 97, 111, 112, 116, 117, 119, 121, 123,
];
