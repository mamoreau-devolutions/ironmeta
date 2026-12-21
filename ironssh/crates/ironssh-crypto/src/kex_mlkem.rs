//! `mlkem768x25519-sha256` ([draft-ietf-sshm-mlkem-hybrid-kex], OpenSSH 9.9): ML-KEM-768 ([FIPS 203]) and
//! X25519 combined, so the exchange stays secure if either holds.
//!
//! - The client's `C_INIT` (in `SSH_MSG_KEX_ECDH_INIT`) is its ML-KEM-768 encapsulation key (1184 bytes)
//!   followed by its X25519 public key (32 bytes).
//! - The server's `S_REPLY` (in `SSH_MSG_KEX_ECDH_REPLY`) is the ML-KEM ciphertext (1088 bytes) for that key
//!   followed by its X25519 public key.
//! - `K = SHA-256(K_PQ || K_CL)`, the ML-KEM shared key then the raw X25519 output, encoded as a `string`
//!   (not an `mpint`) in the exchange hash and the key derivation.
//!
//! [draft-ietf-sshm-mlkem-hybrid-kex]: https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

use core::fmt;

use ironssh_pdu::KexEcdhInit;
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem768};
use zeroize::Zeroizing;

use crate::kex::{Curve25519, KexHash, SharedSecret};
use crate::{CryptoError, CryptoResult};

type DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;
type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

/// Size of an ML-KEM-768 encapsulation key.
const ENCAPSULATION_KEY_LEN: usize = 1184;
/// Size of an ML-KEM-768 ciphertext.
const CIPHERTEXT_LEN: usize = 1088;

fn random<const N: usize>() -> CryptoResult<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|e| CryptoError::Random { reason: e.to_string() })?;
    Ok(bytes)
}

fn invalid(reason: String) -> CryptoError {
    CryptoError::InvalidPublicKey { reason }
}

/// `K = SHA-256(K_PQ || K_CL)` as a `string`.
fn combine(pq: &[u8], classical: &[u8; 32]) -> SharedSecret {
    let mut input = Zeroizing::new(Vec::with_capacity(pq.len() + 32));
    input.extend_from_slice(pq);
    input.extend_from_slice(classical);
    let digest = Zeroizing::new(KexHash::Sha256.digest(&input));
    SharedSecret::from_string(&digest)
}

/// An ephemeral key pair for `mlkem768x25519-sha256`: an ML-KEM-768 decapsulation key and an X25519 key
/// pair. The client uses both; the server only its X25519 pair, and encapsulates to the client's key.
pub struct MlKemX25519 {
    decapsulation_key: DecapsulationKey,
    x25519: Curve25519,
    /// `C_INIT`: the encapsulation key, then the X25519 public key.
    client_init: Vec<u8>,
}

impl MlKemX25519 {
    /// Generates the key pairs from the operating system random number generator.
    pub fn generate() -> CryptoResult<Self> {
        let seed = random::<64>()?;
        Ok(Self::from_parts(
            DecapsulationKey::from_seed((*seed).into()),
            Curve25519::generate()?,
        ))
    }

    fn from_parts(decapsulation_key: DecapsulationKey, x25519: Curve25519) -> Self {
        let mut client_init = decapsulation_key.encapsulation_key().to_bytes().to_vec();
        client_init.extend_from_slice(x25519.public_key());
        Self {
            decapsulation_key,
            x25519,
            client_init,
        }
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

    /// Client side: `K` from the server's `S_REPLY` (ciphertext, then X25519 public key).
    pub(crate) fn client_shared_secret(&self, server_reply: &[u8]) -> CryptoResult<SharedSecret> {
        if server_reply.len() != CIPHERTEXT_LEN + Curve25519::KEY_LEN {
            return Err(invalid(format!(
                "mlkem768x25519 reply of {} bytes, expected {}",
                server_reply.len(),
                CIPHERTEXT_LEN + Curve25519::KEY_LEN
            )));
        }
        let (ciphertext, x25519) = server_reply.split_at(CIPHERTEXT_LEN);
        let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext)
            .map_err(|_| invalid("ML-KEM ciphertext".to_owned()))?;
        // Decapsulation never fails: a bad ciphertext gives a pseudorandom key, so the server's signature
        // over the exchange hash is what catches it.
        let pq = Zeroizing::new(self.decapsulation_key.decapsulate(&ciphertext));
        let classical = self.x25519.raw_shared_secret(x25519)?;
        Ok(combine(&pq, &classical))
    }

    /// Server side: encapsulates to the client's `C_INIT` and returns `S_REPLY` and `K`.
    pub(crate) fn server_encapsulate(&self, client_init: &[u8]) -> CryptoResult<(Vec<u8>, SharedSecret)> {
        if client_init.len() != ENCAPSULATION_KEY_LEN + Curve25519::KEY_LEN {
            return Err(invalid(format!(
                "mlkem768x25519 init of {} bytes, expected {}",
                client_init.len(),
                ENCAPSULATION_KEY_LEN + Curve25519::KEY_LEN
            )));
        }
        let (encapsulation_key, x25519) = client_init.split_at(ENCAPSULATION_KEY_LEN);
        let encoded = ml_kem::Key::<EncapsulationKey>::try_from(encapsulation_key)
            .map_err(|_| invalid("ML-KEM encapsulation key".to_owned()))?;
        // FIPS 203 section 7.2: the key's coefficients must be reduced.
        let encapsulation_key =
            EncapsulationKey::new(&encoded).map_err(|_| invalid("ML-KEM encapsulation key".to_owned()))?;
        let m = random::<32>()?;
        let (ciphertext, pq) = encapsulation_key.encapsulate_deterministic(&(*m).into());
        let pq = Zeroizing::new(pq);
        let classical = self.x25519.raw_shared_secret(x25519)?;
        let mut reply = ciphertext.to_vec();
        reply.extend_from_slice(self.x25519.public_key());
        Ok((reply, combine(&pq, &classical)))
    }
}

impl fmt::Debug for MlKemX25519 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKemX25519").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        let client = MlKemX25519::generate().unwrap();
        let server = MlKemX25519::generate().unwrap();
        assert_eq!(client.public_key().len(), 1216);
        let (reply, server_k) = server.server_encapsulate(client.public_key()).unwrap();
        assert_eq!(reply.len(), 1120);
        let client_k = client.client_shared_secret(&reply).unwrap();
        assert_eq!(client_k, server_k);
        // A string of the 32-byte digest.
        assert_eq!(&client_k.encoded()[..4], &[0, 0, 0, 32]);

        // A tampered ciphertext gives another key (implicit rejection), not an error.
        let mut tampered = reply.clone();
        tampered[10] ^= 1;
        assert_ne!(client.client_shared_secret(&tampered).unwrap(), server_k);
        // Wrong sizes are refused.
        assert!(client.client_shared_secret(&reply[1..]).is_err());
        assert!(server.server_encapsulate(&client.public_key()[1..]).is_err());
    }

    #[test]
    fn unreduced_encapsulation_keys_are_refused() {
        let client = MlKemX25519::generate().unwrap();
        let server = MlKemX25519::generate().unwrap();
        let mut init = client.public_key().to_vec();
        // The first 12-bit coefficient set to 4095, above q = 3329.
        init[0] = 0xff;
        init[1] |= 0x0f;
        assert!(server.server_encapsulate(&init).is_err());
    }

    /// The combination step, against a value computed independently:
    /// SHA-256(32 bytes of 0x01 || 32 bytes of 0x02).
    #[test]
    fn combine_is_sha256_of_the_concatenation() {
        let k = combine(&[1u8; 32], &[2u8; 32]);
        let expected = KexHash::Sha256.digest(&[[1u8; 32], [2u8; 32]].concat());
        assert_eq!(&k.encoded()[4..], expected.as_slice());
    }
}
