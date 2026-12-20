//! Algorithm negotiation and key exchange messages ([RFC 4253] sections 7 and 8, [RFC 5656] section 4).
//!
//! The key exchange specific messages share numbers 30 and 31, so [`Message`](crate::Message) decodes them
//! as [`Message::KexMethod`](crate::Message::KexMethod); decode them with the type of the negotiated method.
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7
//! [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-4

use ironssh_core::{Mpint, NameList};

use crate::msg;
use crate::wire::ssh_message;

/// Pseudo key exchange algorithm a client lists to ask for `SSH_MSG_EXT_INFO` ([RFC 8308] section 2.1).
///
/// [RFC 8308]: https://www.rfc-editor.org/rfc/rfc8308#section-2.1
pub const EXT_INFO_C: &str = "ext-info-c";
/// Pseudo key exchange algorithm a server lists to ask for `SSH_MSG_EXT_INFO`.
pub const EXT_INFO_S: &str = "ext-info-s";
/// Pseudo key exchange algorithm of OpenSSH's strict key exchange (client side), the Terrapin countermeasure.
pub const KEX_STRICT_C: &str = "kex-strict-c-v00@openssh.com";
/// Pseudo key exchange algorithm of OpenSSH's strict key exchange (server side).
pub const KEX_STRICT_S: &str = "kex-strict-s-v00@openssh.com";

ssh_message! {
    /// `SSH_MSG_KEXINIT`: the algorithms a side supports, in order of preference.
    ///
    /// The exchange hash covers the payload of both `KEXINIT` messages exactly as sent, so keep the raw
    /// payload of the peer's message rather than re-encoding this structure.
    pub struct KexInit = msg::KEXINIT;
    {
        /// Random bytes.
        pub cookie: [u8; 16],
        pub kex_algorithms: NameList,
        pub server_host_key_algorithms: NameList,
        pub encryption_algorithms_client_to_server: NameList,
        pub encryption_algorithms_server_to_client: NameList,
        pub mac_algorithms_client_to_server: NameList,
        pub mac_algorithms_server_to_client: NameList,
        pub compression_algorithms_client_to_server: NameList,
        pub compression_algorithms_server_to_client: NameList,
        pub languages_client_to_server: NameList,
        pub languages_server_to_client: NameList,
        /// Whether a guessed key exchange packet follows.
        pub first_kex_packet_follows: bool,
        /// Reserved for future extension; 0.
        pub reserved: u32,
    }
}

ssh_message! {
    /// `SSH_MSG_KEXDH_INIT` (finite field Diffie-Hellman, [RFC 4253] section 8).
    ///
    /// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-8
    pub struct KexDhInit = msg::KEXDH_INIT;
    {
        /// The client's public value `e`.
        pub e: Mpint,
    }
}

ssh_message! {
    /// `SSH_MSG_KEXDH_REPLY`.
    pub struct KexDhReply = msg::KEXDH_REPLY;
    {
        /// Server public host key and certificates (`K_S`).
        pub host_key: Vec<u8>,
        /// The server's public value `f`.
        pub f: Mpint,
        /// Signature of the exchange hash `H`.
        pub signature: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_KEX_ECDH_INIT` ([RFC 5656] section 4).
    ///
    /// The same layout serves `curve25519-sha256` ([RFC 8731]) and the post-quantum hybrid methods such as
    /// `mlkem768x25519-sha256` (`SSH_MSG_KEX_HYBRID_INIT`).
    ///
    /// [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-4
    /// [RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731
    pub struct KexEcdhInit = msg::KEX_ECDH_INIT;
    {
        /// The client's ephemeral public key (`Q_C`, or `C_INIT` for the hybrid methods).
        pub client_public_key: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_KEX_ECDH_REPLY` (and `SSH_MSG_KEX_HYBRID_REPLY`).
    pub struct KexEcdhReply = msg::KEX_ECDH_REPLY;
    {
        /// Server public host key and certificates (`K_S`).
        pub host_key: Vec<u8>,
        /// The server's ephemeral public key (`Q_S`, or `S_REPLY` for the hybrid methods).
        pub server_public_key: Vec<u8>,
        /// Signature of the exchange hash `H`.
        pub signature: Vec<u8>,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::{hex, roundtrip};

    fn name_list(s: &str) -> Vec<u8> {
        let mut out = u32::try_from(s.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn kexinit_layout() {
        let message = KexInit {
            cookie: core::array::from_fn(|i| u8::try_from(i).unwrap()),
            kex_algorithms: NameList::from(["curve25519-sha256", EXT_INFO_C, KEX_STRICT_C]),
            server_host_key_algorithms: NameList::from(["ssh-ed25519"]),
            encryption_algorithms_client_to_server: NameList::from(["chacha20-poly1305@openssh.com"]),
            encryption_algorithms_server_to_client: NameList::from(["chacha20-poly1305@openssh.com"]),
            mac_algorithms_client_to_server: NameList::from(["hmac-sha2-256"]),
            mac_algorithms_server_to_client: NameList::from(["hmac-sha2-256"]),
            compression_algorithms_client_to_server: NameList::from(["none"]),
            compression_algorithms_server_to_client: NameList::from(["none"]),
            languages_client_to_server: NameList::new(),
            languages_server_to_client: NameList::new(),
            first_kex_packet_follows: false,
            reserved: 0,
        };

        let mut expected = vec![20];
        expected.extend(0..16u8);
        expected.extend(name_list("curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com"));
        expected.extend(name_list("ssh-ed25519"));
        expected.extend(name_list("chacha20-poly1305@openssh.com"));
        expected.extend(name_list("chacha20-poly1305@openssh.com"));
        expected.extend(name_list("hmac-sha2-256"));
        expected.extend(name_list("hmac-sha2-256"));
        expected.extend(name_list("none"));
        expected.extend(name_list("none"));
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend([0, 0, 0, 0, 0]);

        roundtrip(&message, Some(&expected));
    }

    #[test]
    fn kexinit_rejects_bad_name_list() {
        let mut bytes = vec![20];
        bytes.extend([0; 16]);
        bytes.extend(name_list("a,,b"));
        assert!(ironssh_core::decode_exact::<KexInit>(&bytes).is_err());
    }

    #[test]
    fn dh() {
        roundtrip(
            &KexDhInit {
                e: Mpint::from_unsigned_be(&[0x80, 0x01]),
            },
            Some(&hex("1e 00000003 008001")),
        );
        roundtrip(
            &KexDhReply {
                host_key: vec![0xaa],
                f: Mpint::from_unsigned_be(&[0x7f]),
                signature: vec![0xbb, 0xcc],
            },
            Some(&hex("1f 00000001 aa 00000001 7f 00000002 bbcc")),
        );
    }

    #[test]
    fn ecdh() {
        roundtrip(
            &KexEcdhInit {
                client_public_key: vec![9; 32],
            },
            None,
        );
        roundtrip(
            &KexEcdhReply {
                host_key: vec![1],
                server_public_key: vec![2, 3],
                signature: vec![],
            },
            Some(&hex("1f 00000001 01 00000002 0203 00000000")),
        );
    }
}
