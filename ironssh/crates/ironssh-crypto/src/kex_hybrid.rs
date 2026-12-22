//! The post-quantum hybrids: a post-quantum key encapsulation mechanism and an elliptic curve exchange
//! combined, so the exchange stays secure if either holds.
//!
//! | Method | Post-quantum | Curve | Hash | Specification |
//! | --- | --- | --- | --- | --- |
//! | `mlkem768x25519-sha256` (OpenSSH 9.9) | ML-KEM-768 | X25519 | SHA-256 | [RFC 10042] |
//! | `mlkem768nistp256-sha256` | ML-KEM-768 | P-256 | SHA-256 | [RFC 10042] |
//! | `mlkem1024nistp384-sha384` | ML-KEM-1024 | P-384 | SHA-384 | [RFC 10042] |
//! | `sntrup761x25519-sha512` (OpenSSH 8.5) | sntrup761 | X25519 | SHA-512 | [draft-ietf-sshm-ntruprime-ssh] |
//!
//! - The client's `C_INIT` (in `SSH_MSG_KEX_ECDH_INIT`) is its encapsulation key followed by its elliptic
//!   curve public key.
//! - The server's `S_REPLY` (in `SSH_MSG_KEX_ECDH_REPLY`) is the ciphertext for that key followed by its
//!   elliptic curve public key.
//! - `K = HASH(K_PQ || K_CL)`, the encapsulated shared key then the elliptic curve one with its full length,
//!   encoded as a `string` (not an `mpint`) in the exchange hash and the key derivation.
//!
//! ML-KEM ([FIPS 203]) comes from `ml-kem`; Streamlined NTRU Prime from `sntrup-kem`, a pre-release crate
//! without a security audit. X25519 is what an attacker without a quantum computer still faces if it is wrong.
//!
//! [RFC 10042]: https://www.rfc-editor.org/rfc/rfc10042
//! [draft-ietf-sshm-ntruprime-ssh]: https://datatracker.ietf.org/doc/draft-ietf-sshm-ntruprime-ssh/
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

use core::fmt;

use chacha20::ChaCha20Rng;
use chacha20::rand_core::SeedableRng as _;
use ironssh_pdu::KexEcdhInit;
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem768, MlKem1024};
use sntrup_kem::sntrup761;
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

/// The post-quantum half's mechanism, which is all the server needs.
#[derive(Debug, Clone, Copy)]
enum Kem {
    MlKem768,
    MlKem1024,
    Sntrup761,
}

/// The client's decapsulation key, the ML-KEM ones boxed as they are a few kilobytes.
enum DecapsulationKey {
    MlKem768(Box<ml_kem::DecapsulationKey<MlKem768>>),
    MlKem1024(Box<ml_kem::DecapsulationKey<MlKem1024>>),
    Sntrup761(sntrup761::DecapsulationKey),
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

impl Kem {
    fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::Sntrup761 => sntrup761::PUBLIC_KEY_SIZE,
        }
    }

    fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
            Self::Sntrup761 => sntrup761::CIPHERTEXT_SIZE,
        }
    }

    fn generate(self) -> CryptoResult<DecapsulationKey> {
        Ok(match self {
            Self::MlKem768 => {
                DecapsulationKey::MlKem768(Box::new(ml_kem::DecapsulationKey::from_seed((*random::<64>()?).into())))
            }
            Self::MlKem1024 => {
                DecapsulationKey::MlKem1024(Box::new(ml_kem::DecapsulationKey::from_seed((*random::<64>()?).into())))
            }
            Self::Sntrup761 => DecapsulationKey::Sntrup761(sntrup761::generate_key_deterministic(&*random::<32>()?).1),
        })
    }

    /// Encapsulates to the peer's encoded key: the ciphertext and the shared key.
    fn encapsulate(self, peer: &[u8]) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Ok(match self {
            Self::MlKem768 => encapsulate!(MlKem768, peer),
            Self::MlKem1024 => encapsulate!(MlKem1024, peer),
            Self::Sntrup761 => {
                // Any bytes of the right length are a key: the coefficients are decoded modulo q.
                let key = sntrup761::EncapsulationKey::try_from(peer).map_err(|e| invalid(e.to_string()))?;
                let mut rng = ChaCha20Rng::from_seed(*random::<32>()?);
                let (ciphertext, shared) = key.encapsulate(&mut rng);
                (ciphertext.as_ref().to_vec(), Zeroizing::new(shared.as_ref().to_vec()))
            }
        })
    }
}

impl DecapsulationKey {
    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::MlKem768(key) => key.encapsulation_key().to_bytes().to_vec(),
            Self::MlKem1024(key) => key.encapsulation_key().to_bytes().to_vec(),
            Self::Sntrup761(key) => key.encapsulation_key().as_ref().to_vec(),
        }
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        Ok(match self {
            Self::MlKem768(key) => decapsulate!(MlKem768, key, ciphertext),
            Self::MlKem1024(key) => decapsulate!(MlKem1024, key, ciphertext),
            // Implicit rejection too.
            Self::Sntrup761(key) => {
                let ciphertext = sntrup761::Ciphertext::try_from(ciphertext).map_err(|e| invalid(e.to_string()))?;
                Zeroizing::new(key.decapsulate(&ciphertext).as_ref().to_vec())
            }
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

/// The mechanism and an ephemeral elliptic curve key pair of `method`, one of the hybrids.
fn halves(method: KexMethod) -> CryptoResult<(Kem, Classical)> {
    let nist = |curve| Ok::<_, CryptoError>(Classical::Nist(NistEcdh::generate(curve)?));
    Ok(match method {
        KexMethod::MlKem768X25519Sha256 => (Kem::MlKem768, Classical::X25519(Curve25519::generate()?)),
        KexMethod::MlKem768NistP256Sha256 => (Kem::MlKem768, nist(KexMethod::EcdhSha2NistP256)?),
        KexMethod::MlKem1024NistP384Sha384 => (Kem::MlKem1024, nist(KexMethod::EcdhSha2NistP384)?),
        KexMethod::Sntrup761X25519Sha512 => (Kem::Sntrup761, Classical::X25519(Curve25519::generate()?)),
        other => {
            return Err(CryptoError::unsupported(format!(
                "{other:?} is not a post-quantum hybrid"
            )));
        }
    })
}

/// Splits the peer's message after the post-quantum part. The curve checks the length of the rest.
fn split(method: KexMethod, message: &[u8], len: usize) -> CryptoResult<(&[u8], &[u8])> {
    message.split_at_checked(len).ok_or_else(|| {
        invalid(format!(
            "{method:?} public value of {} bytes, shorter than its post-quantum part of {len}",
            message.len()
        ))
    })
}

/// The client's ephemeral key pairs of a hybrid: a post-quantum one and an elliptic curve one.
pub struct Hybrid {
    method: KexMethod,
    kem: Kem,
    decapsulation_key: DecapsulationKey,
    classical: Classical,
    /// `C_INIT`: the encapsulation key, then the elliptic curve public key.
    client_init: Vec<u8>,
}

impl Hybrid {
    /// Generates the key pairs of `method`, one of the hybrids, from the operating system random
    /// number generator.
    pub fn generate(method: KexMethod) -> CryptoResult<Self> {
        let (kem, classical) = halves(method)?;
        let decapsulation_key = kem.generate()?;
        let mut client_init = decapsulation_key.public_key();
        client_init.extend_from_slice(classical.public_key());
        Ok(Self {
            method,
            kem,
            decapsulation_key,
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

    /// `K` from the server's `S_REPLY` (ciphertext, then elliptic curve public key).
    pub(crate) fn client_shared_secret(&self, server_reply: &[u8]) -> CryptoResult<SharedSecret> {
        let (ciphertext, peer) = split(self.method, server_reply, self.kem.ciphertext_len())?;
        let classical = self.classical.shared_secret(peer)?;
        let pq = self.decapsulation_key.decapsulate(ciphertext)?;
        Ok(combine(self.method.hash(), &pq, &classical))
    }
}

/// Server side: encapsulates to the client's `C_INIT` and returns `S_REPLY` and `K`. It needs no key pair of its
/// own but the elliptic curve one, which matters: a sntrup761 key costs some 15 ms, before any authentication.
pub(crate) fn server_encapsulate(method: KexMethod, client_init: &[u8]) -> CryptoResult<(Vec<u8>, SharedSecret)> {
    let (kem, ephemeral) = halves(method)?;
    let (key, peer) = split(method, client_init, kem.public_key_len())?;
    let classical = ephemeral.shared_secret(peer)?;
    let (mut reply, pq) = kem.encapsulate(key)?;
    reply.extend_from_slice(ephemeral.public_key());
    Ok((reply, combine(method.hash(), &pq, &classical)))
}

impl fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hybrid")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each method, with the sizes of `C_INIT`, `S_REPLY` and `K`.
    const METHODS: [(KexMethod, usize, usize, usize); 4] = [
        (KexMethod::MlKem768X25519Sha256, 1184 + 32, 1088 + 32, 32),
        (KexMethod::MlKem768NistP256Sha256, 1184 + 65, 1088 + 65, 32),
        (KexMethod::MlKem1024NistP384Sha384, 1568 + 97, 1568 + 97, 48),
        (KexMethod::Sntrup761X25519Sha512, 1158 + 32, 1039 + 32, 64),
    ];

    #[test]
    fn both_sides_agree() {
        for (method, init_len, reply_len, k_len) in METHODS {
            let client = Hybrid::generate(method).unwrap();
            assert_eq!(client.public_key().len(), init_len);
            let (reply, server_k) = server_encapsulate(method, client.public_key()).unwrap();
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
            // Wrong sizes are refused, longer or shorter, down to the post-quantum part alone and nothing.
            let init = client.public_key();
            for bad in [&init[1..], &init[..init_len - 1], &init[..100], &[]] {
                assert!(server_encapsulate(method, bad).is_err(), "{method:?} {}", bad.len());
            }
            assert!(server_encapsulate(method, &[init, &[0]].concat()).is_err());
            for bad in [&reply[1..], &reply[..reply_len - 1], &reply[..100], &[]] {
                assert!(client.client_shared_secret(bad).is_err(), "{method:?} {}", bad.len());
            }
            assert!(client.client_shared_secret(&[&reply[..], &[0]].concat()).is_err());
        }
        assert!(Hybrid::generate(KexMethod::Curve25519Sha256).is_err());
    }

    #[test]
    fn unreduced_ml_kem_encapsulation_keys_are_refused() {
        for (method, ..) in &METHODS[..3] {
            let method = *method;
            let client = Hybrid::generate(method).unwrap();
            let mut init = client.public_key().to_vec();
            // The first 12-bit coefficient set to 4095, above q = 3329.
            init[0] = 0xff;
            init[1] |= 0x0f;
            assert!(server_encapsulate(method, &init).is_err());
        }
    }

    /// Any bytes of the right length are a sntrup761 key or ciphertext: a hostile one must give a key the peer
    /// does not have, never a panic (these tests check for overflows).
    #[test]
    fn hostile_sntrup761_values() {
        let method = KexMethod::Sntrup761X25519Sha512;
        let client = Hybrid::generate(method).unwrap();
        let (reply, server_k) = server_encapsulate(method, client.public_key()).unwrap();
        let mut patterns = vec![vec![0u8; 1158], vec![0xff; 1158], vec![0x80; 1158]];
        for _ in 0..20 {
            patterns.push([&random::<1024>().unwrap()[..], &random::<134>().unwrap()[..]].concat());
        }
        for pattern in patterns {
            let init = [&pattern, &client.public_key()[1158..]].concat();
            let (hostile_reply, hostile_k) = server_encapsulate(method, &init).unwrap();
            assert_eq!(hostile_reply.len(), reply.len());
            assert_ne!(client.client_shared_secret(&hostile_reply).unwrap(), hostile_k);
            let ciphertext = [&pattern[..1039], &reply[1039..]].concat();
            assert_ne!(client.client_shared_secret(&ciphertext).unwrap(), server_k);
        }
        // A low-order X25519 key is refused although the other half is valid.
        let low_order = [&client.public_key()[..1158], &[0; 32]].concat();
        assert_eq!(
            server_encapsulate(method, &low_order).unwrap_err(),
            CryptoError::NonContributory
        );
        // Each byte of the ciphertext counts, the confirmation hash at its end included.
        for at in [0, 500, 1006, 1007, 1038] {
            let mut tampered = reply.clone();
            tampered[at] ^= 1;
            assert_ne!(client.client_shared_secret(&tampered).unwrap(), server_k, "byte {at}");
        }
    }

    /// The combination step: `HASH(K_PQ || K_CL)`, with the leading zeros of `K_CL` kept.
    #[test]
    fn combine_hashes_the_concatenation() {
        for (hash, len) in [(KexHash::Sha256, 32), (KexHash::Sha384, 48), (KexHash::Sha512, 32)] {
            let mut classical = vec![2u8; len];
            classical[0] = 0;
            let k = combine(hash, &[1u8; 32], &classical);
            let expected = hash.digest(&[&[1u8; 32][..], &classical].concat());
            assert_eq!(&k.encoded()[4..], expected.as_slice());
        }
    }
}
