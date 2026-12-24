//! The operations that read and those that act, for a filter such as the `Policy` of `ironmsrpc-proxy`.
//!
//! The lists have all the operations that the specification describes. A filter should allow what it knows rather than
//! refuse the lists that act: a server may have more operations.

/// What reads settings, firewall rules, networks, adapters and products, with the opening and the closing of a store.
///
/// A store may be opened to be written with these. That alone changes nothing.
pub const FASP_READS: &[u16] = &[
    0, 1, 3, 9, 10, 31, 37, 42, 43, 44, 45, 48, 68, 69, 72, 73, 76, 77, 80, 81, 84, 85, 88, 89, 92, 93,
];
/// What reads the IPsec side: connection security and main mode rules, crypto sets and security associations.
pub const FASP_IPSEC_READS: &[u16] = &[16, 26, 27, 28, 36, 38, 39, 41, 51, 57, 60, 61];
/// What only reads, but gives an administrator the preshared keys in the authentication sets.
pub const FASP_SECRETS: &[u16] = &[21, 40, 54, 64, 65];
/// What changes a policy. `RRPC_FWRestoreDefaults` (2) and the ones that delete all of something (8, 15, 20, 25, 35) can
/// cut the computer off.
pub const FASP_ACTIONS: &[u16] = &[
    2, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15, 17, 18, 19, 20, 22, 23, 24, 25, 29, 30, 32, 33, 34, 35, 46, 47, 49, 50, 52,
    53, 55, 56, 58, 59, 62, 63, 66, 67, 70, 71, 74, 75, 78, 79, 82, 83, 86, 87, 90, 91,
];
