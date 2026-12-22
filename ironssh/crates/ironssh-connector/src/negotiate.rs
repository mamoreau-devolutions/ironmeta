//! Algorithm negotiation ([RFC 4253] section 7.1).
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7.1

use ironssh_crypto::{CipherAlgorithm, DirectionAlgorithms, KexMethod, MacAlgorithm};
use ironssh_pdu::kex::{EXT_INFO_S, KEX_STRICT_S};
use ironssh_pdu::{KexInit, NameList};

use crate::compression::Compression;
use crate::{ConnectorError, ConnectorResult};

/// The algorithms a key exchange settled on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedAlgorithms {
    pub kex: KexMethod,
    pub kex_name: String,
    pub host_key: String,
    pub client_to_server: DirectionAlgorithms,
    pub server_to_client: DirectionAlgorithms,
    pub compression_client_to_server: Compression,
    pub compression_server_to_client: Compression,
    /// Whether both sides announced the strict key exchange (sequence numbers reset at each `NEWKEYS`).
    pub strict_kex: bool,
    /// Whether the server accepts `SSH_MSG_EXT_INFO` from the client.
    pub server_ext_info: bool,
}

fn first_match(client: &NameList, server: &NameList, category: &'static str) -> ConnectorResult<String> {
    client
        .first_match(server)
        .map(str::to_owned)
        .ok_or(ConnectorError::NoCommonAlgorithm { category })
}

fn direction(
    ciphers_client: &NameList,
    ciphers_server: &NameList,
    macs_client: &NameList,
    macs_server: &NameList,
) -> ConnectorResult<DirectionAlgorithms> {
    let cipher = first_match(ciphers_client, ciphers_server, "cipher")?;
    let cipher = CipherAlgorithm::from_name(&cipher).ok_or(ConnectorError::NoCommonAlgorithm { category: "cipher" })?;
    let mac = if cipher.is_aead() {
        None
    } else {
        let mac = first_match(macs_client, macs_server, "MAC")?;
        Some(MacAlgorithm::from_name(&mac).ok_or(ConnectorError::NoCommonAlgorithm { category: "MAC" })?)
    };
    Ok(DirectionAlgorithms { cipher, mac })
}

fn compression(client: &NameList, server: &NameList, category: &'static str) -> ConnectorResult<Compression> {
    let name = first_match(client, server, category)?;
    Compression::from_name(&name).ok_or(ConnectorError::NoCommonAlgorithm { category })
}

/// Negotiates the algorithms from the client's and the server's `KEXINIT`.
pub(crate) fn negotiate(client: &KexInit, server: &KexInit) -> ConnectorResult<NegotiatedAlgorithms> {
    let kex_name = first_match(&client.kex_algorithms, &server.kex_algorithms, "key exchange")?;
    let kex = KexMethod::from_name(&kex_name).ok_or(ConnectorError::NoCommonAlgorithm {
        category: "key exchange",
    })?;
    let host_key = first_match(
        &client.server_host_key_algorithms,
        &server.server_host_key_algorithms,
        "host key",
    )?;
    let client_to_server = direction(
        &client.encryption_algorithms_client_to_server,
        &server.encryption_algorithms_client_to_server,
        &client.mac_algorithms_client_to_server,
        &server.mac_algorithms_client_to_server,
    )?;
    let server_to_client = direction(
        &client.encryption_algorithms_server_to_client,
        &server.encryption_algorithms_server_to_client,
        &client.mac_algorithms_server_to_client,
        &server.mac_algorithms_server_to_client,
    )?;
    let compression_client_to_server = compression(
        &client.compression_algorithms_client_to_server,
        &server.compression_algorithms_client_to_server,
        "client-to-server compression",
    )?;
    let compression_server_to_client = compression(
        &client.compression_algorithms_server_to_client,
        &server.compression_algorithms_server_to_client,
        "server-to-client compression",
    )?;
    Ok(NegotiatedAlgorithms {
        kex,
        kex_name,
        host_key,
        client_to_server,
        server_to_client,
        compression_client_to_server,
        compression_server_to_client,
        strict_kex: server.kex_algorithms.contains(KEX_STRICT_S),
        server_ext_info: server.kex_algorithms.contains(EXT_INFO_S),
    })
}

/// Whether the key exchange packet `sender` guessed (`first_kex_packet_follows`) must be ignored: the guess is
/// right only when both sides prefer the same algorithms ([RFC 4253] section 7), even if the exchange settles on
/// the guessed ones anyway. The sender goes by the same rule, and sends the packet again.
///
/// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7
pub(crate) fn wrong_guess(sender: &KexInit, receiver: &KexInit) -> bool {
    let preferred = |init: &KexInit| {
        let first = |names: &NameList| names.iter().next().map(str::to_owned);
        (first(&init.kex_algorithms), first(&init.server_host_key_algorithms))
    };
    sender.first_kex_packet_follows && preferred(sender) != preferred(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kexinit(kex: &[&str], host_key: &[&str], ciphers: &[&str], macs: &[&str]) -> KexInit {
        KexInit {
            kex_algorithms: NameList::from_iter(kex.iter().copied()),
            server_host_key_algorithms: NameList::from_iter(host_key.iter().copied()),
            encryption_algorithms_client_to_server: NameList::from_iter(ciphers.iter().copied()),
            encryption_algorithms_server_to_client: NameList::from_iter(ciphers.iter().copied()),
            mac_algorithms_client_to_server: NameList::from_iter(macs.iter().copied()),
            mac_algorithms_server_to_client: NameList::from_iter(macs.iter().copied()),
            compression_algorithms_client_to_server: NameList::from(["none"]),
            compression_algorithms_server_to_client: NameList::from(["none"]),
            ..KexInit::default()
        }
    }

    #[test]
    fn client_preference_wins() {
        let client = kexinit(
            &["curve25519-sha256", "ext-info-c"],
            &["ssh-ed25519", "rsa-sha2-256"],
            &["aes256-ctr", "aes128-gcm@openssh.com"],
            &["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
        );
        let server = kexinit(
            &[
                "sntrup761x25519-sha512",
                "curve25519-sha256",
                "kex-strict-s-v00@openssh.com",
            ],
            &["rsa-sha2-256", "ssh-ed25519"],
            &["aes128-gcm@openssh.com", "aes256-ctr"],
            &["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"],
        );
        let negotiated = negotiate(&client, &server).unwrap();
        assert_eq!(negotiated.kex, KexMethod::Curve25519Sha256);
        assert_eq!(negotiated.host_key, "ssh-ed25519");
        assert_eq!(negotiated.client_to_server.cipher, CipherAlgorithm::Aes256Ctr);
        assert_eq!(negotiated.client_to_server.mac, Some(MacAlgorithm::HmacSha512Etm));
        assert!(negotiated.strict_kex);
        assert!(!negotiated.server_ext_info);
    }

    #[test]
    fn aead_needs_no_mac() {
        let client = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["chacha20-poly1305@openssh.com"],
            &[],
        );
        let server = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["chacha20-poly1305@openssh.com"],
            &["umac-64@openssh.com"],
        );
        let negotiated = negotiate(&client, &server).unwrap();
        assert_eq!(negotiated.server_to_client.mac, None);
    }

    #[test]
    fn nothing_in_common() {
        let client = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
            &["hmac-sha2-256-etm@openssh.com"],
        );
        let server = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
            &["hmac-sha1"],
        );
        assert_eq!(
            negotiate(&client, &server),
            Err(ConnectorError::NoCommonAlgorithm { category: "MAC" })
        );
        let server = kexinit(
            &["diffie-hellman-group14-sha256"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
            &[],
        );
        assert_eq!(
            negotiate(&client, &server),
            Err(ConnectorError::NoCommonAlgorithm {
                category: "key exchange"
            })
        );
    }

    #[test]
    fn guess() {
        let client = kexinit(
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
            &["hmac-sha2-256-etm@openssh.com"],
        );
        let mut server = kexinit(
            &["curve25519-sha256"],
            &["rsa-sha2-256", "ssh-ed25519"],
            &["aes128-ctr"],
            &["hmac-sha2-256-etm@openssh.com"],
        );
        assert!(!wrong_guess(&server, &client));
        server.first_kex_packet_follows = true;
        assert!(wrong_guess(&server, &client));
        server.server_host_key_algorithms = client.server_host_key_algorithms.clone();
        assert!(!wrong_guess(&server, &client));
    }
}
