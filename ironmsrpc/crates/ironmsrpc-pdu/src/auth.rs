//! The `sec_trailer` and the authentication token (\[C706\] 13.2.6.1 `auth_verifier_co_t`, [MS-RPCE] 2.2.2.11).

use ironmsrpc_core::align_up;

use crate::header::AUTH_PAD_ALIGNMENT;

/// `auth_type`: the security provider ([MS-RPCE] 2.2.1.1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AuthType(pub u8);

impl AuthType {
    pub const NONE: Self = Self(0x00);
    /// SPNEGO (Kerberos or NTLM).
    pub const GSS_NEGOTIATE: Self = Self(0x09);
    /// NTLM.
    pub const WINNT: Self = Self(0x0A);
    pub const GSS_SCHANNEL: Self = Self(0x0E);
    pub const GSS_KERBEROS: Self = Self(0x10);
    /// Netlogon secure channel ([MS-NRPC]).
    pub const NETLOGON: Self = Self(0x44);
    pub const DEFAULT: Self = Self(0xFF);
}

/// `auth_level` ([MS-RPCE] 2.2.1.1.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct AuthLevel(pub u8);

impl AuthLevel {
    pub const DEFAULT: Self = Self(0x00);
    pub const NONE: Self = Self(0x01);
    pub const CONNECT: Self = Self(0x02);
    pub const CALL: Self = Self(0x03);
    pub const PKT: Self = Self(0x04);
    pub const PKT_INTEGRITY: Self = Self(0x05);
    pub const PKT_PRIVACY: Self = Self(0x06);
}

/// The authentication part of a PDU: the `sec_trailer` and the token that follows it.
///
/// It starts at offset `frag_length - auth_length - 8` of the PDU. The `pad_length` padding octets in front of
/// it align it to 16 bytes from the start of the stub data. In request, response and fault PDUs those octets are
/// part of `stub_data` (they are protected along with it); in the other PDUs the encoder writes them as zeros
/// and the decoder skips them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthVerifier {
    pub auth_type: AuthType,
    pub auth_level: AuthLevel,
    /// `auth_pad_length`.
    pub pad_length: u8,
    /// `auth_context_id`: the security context, when several share the connection.
    pub context_id: u32,
    /// The token of the security provider (`auth_length` bytes).
    pub token: Vec<u8>,
}

impl AuthVerifier {
    /// Number of padding octets that align the `sec_trailer` after `stub_len` bytes of stub data.
    pub const fn pad_length_for(stub_len: usize) -> u8 {
        // Always below 16.
        (align_up(stub_len, AUTH_PAD_ALIGNMENT) - stub_len) as u8
    }
}
