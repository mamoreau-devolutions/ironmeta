//! Message numbers ([RFC 4250] section 4.1, [RFC 8308], [RFC 4256], [RFC 5656]).
//!
//! Numbers 30 to 49 belong to the negotiated key exchange method and numbers 60 to 79 to the current user
//! authentication method, so several names share a number.
//!
//! [RFC 4250]: https://www.rfc-editor.org/rfc/rfc4250#section-4.1
//! [RFC 8308]: https://www.rfc-editor.org/rfc/rfc8308
//! [RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256
//! [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656

use core::ops::RangeInclusive;

// Transport layer generic messages.
pub const DISCONNECT: u8 = 1;
pub const IGNORE: u8 = 2;
pub const UNIMPLEMENTED: u8 = 3;
pub const DEBUG: u8 = 4;
pub const SERVICE_REQUEST: u8 = 5;
pub const SERVICE_ACCEPT: u8 = 6;
pub const EXT_INFO: u8 = 7;
pub const NEWCOMPRESS: u8 = 8;

// Algorithm negotiation.
pub const KEXINIT: u8 = 20;
pub const NEWKEYS: u8 = 21;

/// Numbers whose meaning depends on the negotiated key exchange method.
pub const KEX_METHOD_SPECIFIC: RangeInclusive<u8> = 30..=49;
/// `SSH_MSG_KEXDH_INIT` (Diffie-Hellman, [RFC 4253] section 8).
///
/// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-8
pub const KEXDH_INIT: u8 = 30;
pub const KEXDH_REPLY: u8 = 31;
/// `SSH_MSG_KEX_ECDH_INIT` ([RFC 5656], also used by curve25519 and the post-quantum hybrid methods).
///
/// [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-7.1
pub const KEX_ECDH_INIT: u8 = 30;
pub const KEX_ECDH_REPLY: u8 = 31;

// User authentication generic messages.
pub const USERAUTH_REQUEST: u8 = 50;
pub const USERAUTH_FAILURE: u8 = 51;
pub const USERAUTH_SUCCESS: u8 = 52;
pub const USERAUTH_BANNER: u8 = 53;

/// Numbers whose meaning depends on the current user authentication method.
pub const USERAUTH_METHOD_SPECIFIC: RangeInclusive<u8> = 60..=79;
/// `publickey` method.
pub const USERAUTH_PK_OK: u8 = 60;
/// `password` method.
pub const USERAUTH_PASSWD_CHANGEREQ: u8 = 60;
/// `keyboard-interactive` method ([RFC 4256]).
///
/// [RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256
pub const USERAUTH_INFO_REQUEST: u8 = 60;
pub const USERAUTH_INFO_RESPONSE: u8 = 61;
/// `gssapi-with-mic` ([RFC 4462] section 3).
///
/// [RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462#section-3
pub const USERAUTH_GSSAPI_RESPONSE: u8 = 60;
pub const USERAUTH_GSSAPI_TOKEN: u8 = 61;
pub const USERAUTH_GSSAPI_EXCHANGE_COMPLETE: u8 = 63;
pub const USERAUTH_GSSAPI_ERROR: u8 = 64;
pub const USERAUTH_GSSAPI_ERRTOK: u8 = 65;
pub const USERAUTH_GSSAPI_MIC: u8 = 66;

// Connection protocol generic messages.
pub const GLOBAL_REQUEST: u8 = 80;
pub const REQUEST_SUCCESS: u8 = 81;
pub const REQUEST_FAILURE: u8 = 82;

// Channel related messages.
pub const CHANNEL_OPEN: u8 = 90;
pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub const CHANNEL_OPEN_FAILURE: u8 = 92;
pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
pub const CHANNEL_DATA: u8 = 94;
pub const CHANNEL_EXTENDED_DATA: u8 = 95;
pub const CHANNEL_EOF: u8 = 96;
pub const CHANNEL_CLOSE: u8 = 97;
pub const CHANNEL_REQUEST: u8 = 98;
pub const CHANNEL_SUCCESS: u8 = 99;
pub const CHANNEL_FAILURE: u8 = 100;
