//! The ML-KEM hybrids ([RFC 10042]): ML-KEM ([FIPS 203]) and an elliptic curve
//! exchange combined, so the exchange stays secure if either holds.
//!
//! | Method | ML-KEM | Curve | Hash |
//! | --- | --- | --- | --- |
//! | `mlkem768x25519-sha256` (OpenSSH 9.9) | 768 | X25519 | SHA-256 |
//! | `mlkem768nistp256-sha256` | 768 | P-256 | SHA-256 |
//! | `mlkem1024nistp384-sha384` | 1024 | P-384 | SHA-384 |
//!
//! - The client's `C_INIT` (in `SSH_MSG_KEX_ECDH_INIT`) is its ML-KEM encapsulation key followed by its
//!   elliptic curve public key.
//! - The server's `S_REPLY` (in `SSH_MSG_KEX_ECDH_REPLY`) is the ML-KEM ciphertext for that key followed by
//!   its elliptic curve public key.
//! - `K = HASH(K_PQ || K_CL)`, the ML-KEM shared key then the elliptic curve one with its full length,
//!   encoded as a `string` (not an `mpint`) in the exchange hash and the key derivation.
//!
//! [RFC 10042]: https://www.rfc-editor.org/rfc/rfc10042
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

use core::fmt;

use ironssh_pdu::KexEcdhInit;
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem768, MlKem1024};
use zeroize::Zeroizing;

use crate::kex::{Curve25519, KexHash, KexMethod, NistEcdh, SharedSecret};
use crate::{CryptoError, CryptoResult};

fn random<const N: usize>() -> CryptoResult<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|e| CryptoError::Random { reason: e.to_string() })?;
    Ok(bytes)
}

fn invalid(reason: impl Into<String>) -> CryptoError {
    CryptoError::InvalidPublicKey { reason: reason.into() }
}

/// `K = HASH(K_PQ || K_CL)` as a `string`.
fn combine(hash: KexHash, pq: &[u8], classical: &[u8]) -> SharedSecret {
    let mut input = Zeroizing::new(Vec::with_capacity(pq.len() + classical.len()));
    input.extend_from_slice(pq);
    input.extend_from_slice(classical);
    let digest = Zeroizing::new(hash.digest(&input));
    SharedSecret::from_string(&digest)
}

/// The ML-KEM half: the client's decapsulation key, boxed as it is a few kilobytes.
enum PostQuantum {
    MlKem768(Box<ml_kem::DecapsulationKey<MlKem768>>),
    MlKem1024(Box<ml_kem::DecapsulationKey<MlKem1024>>),
}

/// Encapsulates to an encoded encapsulation key: the ciphertext and the shared key.
macro_rules! encapsulate {
    ($set:ty, $key:expr) => {{
        type Key = ml_kem::EncapsulationKey<$set>;
        let encoded = ml_kem::Key::<Key>::try_from($key).map_err(|_| invalid("ML-KEM encapsulation key"))?;
        // FIPS 203 section 7.2: the key's coefficients must be reduced.
        let key = Key::new(&encoded).map_err(|_| invalid("ML-KEM encapsulation key"))?;
        let m = random::<32>()?;
        let (ciphertext, shared) = key.encapsulate_deterministic(&(*m).into());
        let shared = Zeroizing::new(shared);
        (ciphertext.to_vec(), Zeroizing::new(shared.to_vec()))
    }};
}

/// The shared key of an encoded ciphertext. Decapsulation never fails: a bad ciphertext gives a pseudorandom
/// key, so the server's signature over the exchange hash is what catches it.
macro_rules! decapsulate {
    ($set:ty, $key:expr, $ciphertext:expr) => {{
        let ciphertext = ml_kem::Ciphertext::<$set>::try_from($ciphertext).map_err(|_| invalid("ML-KEM ciphertext"))?;
        let shared = Zeroizing::new($key.decapsulate(&ciphertext));
        Zeroizing::new(shared.to_vec())
    }};
}

impl PostQuantum {
    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::MlKem768(key) => key.encapsulation_key().to_bytes().to_vec(),
            Self::MlKem1024(key) => key.encapsulation_key().to_bytes().to_vec(),
        }
    }

    fn public_key_len(&self) -> usize {
        match self {
            Self::MlKem768(_) => 1184,
            Self::MlKem1024(_) => 1568,
        }
    }

    fn ciphertext_len(&self) -> usize {
        match self {
            Self::MlKem768(_) => 1088,
            Self::MlKem1024(_) => 1568,
        }
    }

    /// Encapsulates to the peer's key, which is for the same parameter set.
    fn encapsulate(&self, peer: &[u8]) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Ok(match self {
            Self::MlKem768(_) => encapsulate!(MlKem768, peer),
            Self::MlKem1024(_) => encapsulate!(MlKem1024, peer),
        })
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        Ok(match self {
            Self::MlKem768(key) => decapsulate!(MlKem768, key, ciphertext),
            Self::MlKem1024(key) => decapsulate!(MlKem1024, key, ciphertext),
        })
    }
}

/// The elliptic curve half.
enum Classical {
    X25519(Curve25519),
    Nist(NistEcdh),
}

impl Classical {
    fn public_key(&self) -> &[u8] {
        match self {
            Self::X25519(exchange) => exchange.public_key(),
            Self::Nist(exchange) => exchange.public_key(),
        }
    }

    fn shared_secret(&self, peer: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        match self {
            Self::X25519(exchange) => Ok(Zeroizing::new(exchange.raw_shared_secret(peer)?.to_vec())),
            Self::Nist(exchange) => exchange.raw_shared_secret(peer),
        }
    }
}

/// The ephemeral key pairs of an ML-KEM hybrid: an ML-KEM decapsulation key and an elliptic curve key pair.
/// The client uses both; the server only the latter, and encapsulates to the client's key.
pub struct MlKemHybrid {
    method: KexMethod,
    post_quantum: PostQuantum,
    classical: Classical,
    /// `C_INIT`: the encapsulation key, then the elliptic curve public key.
    client_init: Vec<u8>,
}

impl MlKemHybrid {
    /// Generates the key pairs of `method`, one of the ML-KEM hybrids, from the operating system random
    /// number generator.
    pub fn generate(method: KexMethod) -> CryptoResult<Self> {
        let seed = random::<64>()?;
        let mlkem768 = || PostQuantum::MlKem768(Box::new(ml_kem::DecapsulationKey::from_seed((*seed).into())));
        let (post_quantum, classical) = match method {
            KexMethod::MlKem768X25519Sha256 => (mlkem768(), Classical::X25519(Curve25519::generate()?)),
            KexMethod::MlKem768NistP256Sha256 => (
                mlkem768(),
                Classical::Nist(NistEcdh::generate(KexMethod::EcdhSha2NistP256)?),
            ),
            KexMethod::MlKem1024NistP384Sha384 => (
                PostQuantum::MlKem1024(Box::new(ml_kem::DecapsulationKey::from_seed((*seed).into()))),
                Classical::Nist(NistEcdh::generate(KexMethod::EcdhSha2NistP384)?),
            ),
            other => return Err(CryptoError::unsupported(format!("{other:?} is not an ML-KEM hybrid"))),
        };
        let mut client_init = post_quantum.public_key();
        client_init.extend_from_slice(classical.public_key());
        Ok(Self {
            method,
            post_quantum,
            classical,
            client_init,
        })
    }

    pub fn method(&self) -> KexMethod {
        self.method
    }

    /// The client's `C_INIT`.
    pub fn public_key(&self) -> &[u8] {
        &self.client_init
    }

    /// The client's `SSH_MSG_KEX_ECDH_INIT`.
    pub fn init_message(&self) -> KexEcdhInit {
        KexEcdhInit {
            client_public_key: self.client_init.clone(),
        }
    }

    /// Splits the peer's message after the ML-KEM part. The curve checks the length of the rest.
    fn split<'a>(&self, message: &'a [u8], len: usize) -> CryptoResult<(&'a [u8], &'a [u8])> {
        message.split_at_checked(len).ok_or_else(|| {
            invalid(format!(
                "{:?} public value of {} bytes, shorter than its ML-KEM part of {len}",
                self.method,
                message.len()
            ))
        })
    }

    /// Client side: `K` from the server's `S_REPLY` (ciphertext, then elliptic curve public key).
    pub(crate) fn client_shared_secret(&self, server_reply: &[u8]) -> CryptoResult<SharedSecret> {
        let (ciphertext, peer) = self.split(server_reply, self.post_quantum.ciphertext_len())?;
        let classical = self.classical.shared_secret(peer)?;
        let pq = self.post_quantum.decapsulate(ciphertext)?;
        Ok(combine(self.method.hash(), &pq, &classical))
    }

    /// Server side: encapsulates to the client's `C_INIT` and returns `S_REPLY` and `K`.
    pub(crate) fn server_encapsulate(&self, client_init: &[u8]) -> CryptoResult<(Vec<u8>, SharedSecret)> {
        let (key, peer) = self.split(client_init, self.post_quantum.public_key_len())?;
        let classical = self.classical.shared_secret(peer)?;
        let (mut reply, pq) = self.post_quantum.encapsulate(key)?;
        reply.extend_from_slice(self.classical.public_key());
        Ok((reply, combine(self.method.hash(), &pq, &classical)))
    }
}

impl fmt::Debug for MlKemHybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKemHybrid")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each method, with the sizes of `C_INIT`, `S_REPLY` and `K`.
    const METHODS: [(KexMethod, usize, usize, usize); 3] = [
        (KexMethod::MlKem768X25519Sha256, 1184 + 32, 1088 + 32, 32),
        (KexMethod::MlKem768NistP256Sha256, 1184 + 65, 1088 + 65, 32),
        (KexMethod::MlKem1024NistP384Sha384, 1568 + 97, 1568 + 97, 48),
    ];

    #[test]
    fn both_sides_agree() {
        for (method, init_len, reply_len, k_len) in METHODS {
            let client = MlKemHybrid::generate(method).unwrap();
            let server = MlKemHybrid::generate(method).unwrap();
            assert_eq!(client.public_key().len(), init_len);
            let (reply, server_k) = server.server_encapsulate(client.public_key()).unwrap();
            assert_eq!(reply.len(), reply_len);
            let client_k = client.client_shared_secret(&reply).unwrap();
            assert_eq!(client_k, server_k);
            // A string of the digest.
            assert_eq!(client_k.encoded().len(), 4 + k_len);
            assert_eq!(&client_k.encoded()[..4], &u32::try_from(k_len).unwrap().to_be_bytes());

            // A tampered ciphertext gives another key (implicit rejection), not an error.
            let mut tampered = reply.clone();
            tampered[10] ^= 1;
            assert_ne!(client.client_shared_secret(&tampered).unwrap(), server_k);
            // Wrong sizes are refused, longer or shorter, down to the ML-KEM part alone and nothing.
            let init = client.public_key();
            for bad in [&init[1..], &init[..init_len - 1], &init[..100], &[]] {
                assert!(server.server_encapsulate(bad).is_err(), "{method:?} {}", bad.len());
            }
            assert!(server.server_encapsulate(&[init, &[0]].concat()).is_err());
            for bad in [&reply[1..], &reply[..reply_len - 1], &reply[..100], &[]] {
                assert!(client.client_shared_secret(bad).is_err(), "{method:?} {}", bad.len());
            }
            assert!(client.client_shared_secret(&[&reply[..], &[0]].concat()).is_err());
        }
        assert!(MlKemHybrid::generate(KexMethod::Curve25519Sha256).is_err());
    }

    #[test]
    fn unreduced_encapsulation_keys_are_refused() {
        for (method, ..) in METHODS {
            let client = MlKemHybrid::generate(method).unwrap();
            let server = MlKemHybrid::generate(method).unwrap();
            let mut init = client.public_key().to_vec();
            // The first 12-bit coefficient set to 4095, above q = 3329.
            init[0] = 0xff;
            init[1] |= 0x0f;
            assert!(server.server_encapsulate(&init).is_err());
        }
    }

    /// The combination step: `HASH(K_PQ || K_CL)`, with the leading zeros of `K_CL` kept.
    #[test]
    fn combine_hashes_the_concatenation() {
        for (hash, len) in [(KexHash::Sha256, 32), (KexHash::Sha384, 48)] {
            let mut classical = vec![2u8; len];
            classical[0] = 0;
            let k = combine(hash, &[1u8; 32], &classical);
            let expected = hash.digest(&[&[1u8; 32][..], &classical].concat());
            assert_eq!(&k.encoded()[4..], expected.as_slice());
        }
    }
}
