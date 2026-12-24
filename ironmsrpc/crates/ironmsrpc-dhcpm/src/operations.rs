//! The operations of the two interfaces that read and those that act, for a filter such as the `Policy` of
//! `ironmsrpc-proxy`.
//!
//! The lists have all the operations that the specification describes. A filter should allow what it knows rather than
//! refuse the lists that act: a server may have more operations.

/// What only reads in [`DHCPSRV`](crate::DHCPSRV).
pub const DHCPSRV_READS: &[u16] = &[
    2, 3, 5, 10, 13, 14, 18, 20, 21, 22, 23, 26, 28, 30, 34, 35, 37, 40, 42, 43, 46, 47, 49,
];
/// What changes the server, its scopes and their leases in [`DHCPSRV`](crate::DHCPSRV). `R_DhcpScanDatabase` (27) is
/// here because a flag makes it repair what it finds.
pub const DHCPSRV_ACTIONS: &[u16] = &[
    0, 1, 4, 6, 7, 8, 9, 11, 12, 15, 16, 17, 19, 24, 25, 27, 29, 31, 32, 33, 36, 38, 39, 41, 44, 45, 48, 50,
];
/// What only reads in [`DHCPSRV2`](crate::DHCPSRV2), without [`DHCPSRV2_SECRETS`].
pub const DHCPSRV2_READS: &[u16] = &[
    0, 2, 3, 5, 11, 13, 16, 17, 21, 22, 27, 28, 29, 30, 31, 33, 34, 35, 38, 40, 42, 46, 49, 50, 53, 55, 56, 58, 60, 63,
    64, 66, 68, 69, 72, 77, 78, 80, 81, 85, 86, 88, 97, 98, 99, 103, 105, 106, 109, 112, 115, 117, 118, 119, 120, 121,
    123, 125, 127, 129, 130, 132,
];
/// What only reads in [`DHCPSRV2`](crate::DHCPSRV2), but gives an administrator the shared secrets of the failover
/// relationships: `R_DhcpV4FailoverGetRelationship`, `R_DhcpV4FailoverEnumRelationship` and
/// `R_DhcpV4FailoverGetScopeRelationship`.
pub const DHCPSRV2_SECRETS: &[u16] = &[92, 93, 96];
/// What changes the server, its scopes and their leases in [`DHCPSRV2`](crate::DHCPSRV2). `R_DhcpScanMDatabase` (8) is
/// here because a flag makes it repair what it finds.
pub const DHCPSRV2_ACTIONS: &[u16] = &[
    1, 4, 6, 7, 8, 9, 10, 12, 14, 15, 18, 19, 20, 23, 24, 25, 26, 32, 36, 37, 39, 41, 43, 44, 45, 47, 48, 51, 52, 54,
    57, 59, 61, 62, 65, 67, 70, 71, 73, 74, 75, 76, 79, 82, 83, 84, 87, 89, 90, 91, 94, 95, 100, 101, 102, 104, 107,
    108, 110, 111, 113, 114, 116, 122, 124, 126, 128, 131,
];
