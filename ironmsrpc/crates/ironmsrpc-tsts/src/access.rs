//! The operations of each interface that read and those that act, for a filter such as the `Policy` of
//! `ironmsrpc-proxy`: `Policy::new().allow_operations(TERMSRV_SESSION, TERMSRV_SESSION_READS.iter().copied())` lets a
//! client look at the sessions and refuses the rest.
//!
//! The two lists of an interface have all the operations that the specification describes. The ones that open and close
//! handles, filter or wait are with those that read, for reading needs them. A filter should allow what it knows rather
//! than refuse the lists that act: a server may have more operations.

/// What reads in [`TERMSRV_SESSION`](crate::TERMSRV_SESSION).
pub const TERMSRV_SESSION_READS: &[u16] = &[0, 1, 5, 6, 7, 8, 10, 11, 12, 15, 16, 17, 21];
/// Connect, disconnect, log off and the message box.
pub const TERMSRV_SESSION_ACTIONS: &[u16] = &[2, 3, 4, 9];

/// All of [`TERMSRV_ENUMERATION`](crate::TERMSRV_ENUMERATION).
pub const TERMSRV_ENUMERATION_READS: &[u16] = &[0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11];
/// Nothing acts there.
pub const TERMSRV_ENUMERATION_ACTIONS: &[u16] = &[];

/// All of [`TERMSRV_NOTIFICATION`](crate::TERMSRV_NOTIFICATION).
pub const TERMSRV_NOTIFICATION_READS: &[u16] = &[0, 1, 2, 3];
/// Nothing acts there.
pub const TERMSRV_NOTIFICATION_ACTIONS: &[u16] = &[];

/// All of [`RCM_PUBLIC`](crate::RCM_PUBLIC). The structures about a client and a configuration have room for a
/// password.
pub const RCM_PUBLIC_READS: &[u16] = &[0, 1, 2, 3, 4, 8, 9, 10, 11];
/// Nothing acts there.
pub const RCM_PUBLIC_ACTIONS: &[u16] = &[];

/// What reads in [`RCM_LISTENER`](crate::RCM_LISTENER).
pub const RCM_LISTENER_READS: &[u16] = &[0, 1, 4];
/// Stop and start.
pub const RCM_LISTENER_ACTIONS: &[u16] = &[2, 3];

/// All of [`TSVIP_PUBLIC`](crate::TSVIP_PUBLIC).
pub const TSVIP_PUBLIC_READS: &[u16] = &[0];
/// Nothing acts there.
pub const TSVIP_PUBLIC_ACTIONS: &[u16] = &[];

/// Nothing only reads in [`SESSENV_PUBLIC`](crate::SESSENV_PUBLIC).
pub const SESSENV_PUBLIC_READS: &[u16] = &[];
/// The invitation into a session.
pub const SESSENV_PUBLIC_ACTIONS: &[u16] = &[0];

/// What reads in [`WINSTATION`](crate::WINSTATION). The query of information is one, although a class of it asks for
/// the token of a user, and so is the wait for events, although a mask of it ends other waits: a filter that minds has
/// to read the request.
pub const WINSTATION_READS: &[u16] = &[0, 1, 2, 3, 5, 8, 9, 16, 34, 36, 43, 44, 45, 53, 60, 61, 62, 65, 70];
/// Rename, set information, message, connect, disconnect, reset, shutdown, shadow and its end, break point, the
/// methods that make the server read its settings again, the end of a process, and the two that make the server
/// connect to another computer.
pub const WINSTATION_ACTIONS: &[u16] = &[4, 6, 7, 10, 13, 14, 15, 17, 29, 30, 37, 46, 58, 59, 66, 75];
