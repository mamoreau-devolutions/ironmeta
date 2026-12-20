//! Key derivation ([RFC 4253] section 7.2).
//!
//! ```text
//! K1 = HASH(K || H || X || session_id)    X = "A" to "F"
//! K2 = HASH(K || H || K1)
//! K3 = HASH(K || H || K1 || K2)
//! key = K1 || K2 || K3 || ...
//! ```
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7.2

use core::fmt;

use zeroize::Zeroizing;

use crate::{KexHash, KexOutput, SharedSecret};

/// Derives `len` bytes of key material for the letter `letter` (`b'A'` to `b'F'`).
pub fn derive_key(
    hash: KexHash,
    shared_secret: &SharedSecret,
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let prefix_len = shared_secret.encoded().len() + exchange_hash.len();
    let mut input = Zeroizing::new(Vec::with_capacity(prefix_len + 1 + session_id.len().max(len)));
    input.extend_from_slice(shared_secret.encoded());
    input.extend_from_slice(exchange_hash);
    input.push(letter);
    input.extend_from_slice(session_id);

    let mut key = Zeroizing::new(Vec::with_capacity(len + hash.output_len()));
    key.extend_from_slice(&Zeroizing::new(hash.digest(&input)));
    while key.len() < len {
        // Kn = HASH(K || H || K1 || ... || Kn-1)
        input.truncate(prefix_len);
        input.extend_from_slice(&key);
        key.extend_from_slice(&Zeroizing::new(hash.digest(&input)));
    }
    key.truncate(len);
    key
}

/// Sizes of the keys of one direction, set by the negotiated cipher and MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeySizes {
    /// Initial IV (or nonce) length.
    pub iv_len: usize,
    /// Encryption key length.
    pub key_len: usize,
    /// Integrity key length (0 with an AEAD cipher).
    pub mac_key_len: usize,
}

/// The keys of one direction. Zeroed on drop; `Debug` prints only their lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectionKeys {
    pub iv: Zeroizing<Vec<u8>>,
    pub encryption_key: Zeroizing<Vec<u8>>,
    pub integrity_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectionKeys")
            .field("iv_len", &self.iv.len())
            .field("encryption_key_len", &self.encryption_key.len())
            .field("integrity_key_len", &self.integrity_key.len())
            .finish()
    }
}

/// The six keys of [RFC 4253] section 7.2.
///
/// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-7.2
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// Letters `A` (IV), `C` (encryption) and `E` (integrity).
    pub client_to_server: DirectionKeys,
    /// Letters `B` (IV), `D` (encryption) and `F` (integrity).
    pub server_to_client: DirectionKeys,
}

impl SessionKeys {
    /// Derives the keys of a key exchange. `session_id` is the exchange hash of the first key exchange of the
    /// connection (equal to `output.exchange_hash` the first time).
    pub fn derive(
        output: &KexOutput,
        session_id: &[u8],
        client_to_server: KeySizes,
        server_to_client: KeySizes,
    ) -> Self {
        let derive = |letter, len| {
            derive_key(
                output.hash,
                &output.shared_secret,
                &output.exchange_hash,
                letter,
                session_id,
                len,
            )
        };
        Self {
            client_to_server: DirectionKeys {
                iv: derive(b'A', client_to_server.iv_len),
                encryption_key: derive(b'C', client_to_server.key_len),
                integrity_key: derive(b'E', client_to_server.mac_key_len),
            },
            server_to_client: DirectionKeys {
                iv: derive(b'B', server_to_client.iv_len),
                encryption_key: derive(b'D', server_to_client.key_len),
                integrity_key: derive(b'F', server_to_client.mac_key_len),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    fn output() -> KexOutput {
        KexOutput {
            shared_secret: SharedSecret::from_unsigned_be(&hex(
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            )),
            exchange_hash: (0..32).collect(),
            hash: KexHash::Sha256,
        }
    }

    /// Expected values computed independently with Python's `hashlib`.
    #[test]
    fn derivation_vectors() {
        let output = output();
        let session_id: Vec<u8> = (100..132).collect();
        let short = derive_key(
            KexHash::Sha256,
            &output.shared_secret,
            &output.exchange_hash,
            b'A',
            &session_id,
            12,
        );
        assert_eq!(short.as_slice(), hex(KEY_A_12));
        // 64 bytes need K1 and K2.
        let long = derive_key(
            KexHash::Sha256,
            &output.shared_secret,
            &output.exchange_hash,
            b'C',
            &session_id,
            64,
        );
        assert_eq!(long.as_slice(), hex(KEY_C_64));
        // 80 bytes need K3 as well; a prefix of a longer key is the shorter key.
        let longer = derive_key(
            KexHash::Sha256,
            &output.shared_secret,
            &output.exchange_hash,
            b'C',
            &session_id,
            80,
        );
        assert_eq!(&longer[..64], long.as_slice());
        assert_eq!(longer.as_slice(), hex(KEY_C_80));
    }

    const KEY_A_12: &str = "aa40a9c7f1878b9e29ecd3c9";
    const KEY_C_64: &str = "dfa4867e6ab9f46023fe2e578a83948da9652e246cd76ad4333d0b7de00c7218c33705ab410652651f800e3c82c71de85d9f0874d3261639a77d5aaad9b3b3c6";
    const KEY_C_80: &str = "dfa4867e6ab9f46023fe2e578a83948da9652e246cd76ad4333d0b7de00c7218c33705ab410652651f800e3c82c71de85d9f0874d3261639a77d5aaad9b3b3c634094723998ad4e39cdac261b029e760";

    #[test]
    fn session_keys() {
        let output = output();
        let aead = KeySizes {
            iv_len: 12,
            key_len: 32,
            mac_key_len: 0,
        };
        let keys = SessionKeys::derive(&output, &output.exchange_hash, aead, aead);
        assert_eq!(keys.client_to_server.iv.len(), 12);
        assert_eq!(keys.client_to_server.encryption_key.len(), 32);
        assert!(keys.client_to_server.integrity_key.is_empty());
        assert_ne!(
            keys.client_to_server.encryption_key,
            keys.server_to_client.encryption_key
        );
        let debug = format!("{keys:?}");
        assert!(debug.contains("encryption_key_len: 32"), "{debug}");
    }
}
