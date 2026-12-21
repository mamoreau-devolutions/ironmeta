//! Finite-field Diffie-Hellman: `diffie-hellman-group14-sha256` ([RFC 8268]) and
//! `diffie-hellman-group16-sha512` / `diffie-hellman-group18-sha512` ([RFC 8268]), on the MODP groups of
//! [RFC 3526] with generator 2.
//!
//! The messages are those of the ECDH methods (`SSH_MSG_KEXDH_INIT` / `REPLY` share their numbers): an
//! `mpint` on the wire is a `string` holding the minimal two's complement bytes, so `e` and `f` travel in
//! the public key fields, and the exchange hash is the same.
//!
//! [RFC 8268]: https://www.rfc-editor.org/rfc/rfc8268
//! [RFC 3526]: https://www.rfc-editor.org/rfc/rfc3526

use core::fmt;

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use ironssh_pdu::{KexEcdhInit, KexEcdhReply};
use zeroize::Zeroizing;

use crate::kex::{KexMethod, KexOutput, SharedSecret, Transcript, ecdh_client_finish};
use crate::{CryptoError, CryptoResult, HostKey};

/// Size of the private exponent: twice the 256-bit strength of the largest group's hash, as OpenSSH does.
const EXPONENT_BITS: u32 = 512;

const MODP_2048: &[&str] = &[
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
];

const MODP_4096: &[&str] = &[
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6",
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF",
];

const MODP_8192: &[&str] = &[
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6",
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BD",
    "F8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B",
    "DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6",
    "D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA",
    "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55C",
    "DA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4",
    "38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F568",
    "3423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B",
    "4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A36",
    "4597E899A0255DC164F31CC50846851DF9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92",
    "4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA9E3050E2765694DFC81F56E880B96E71",
    "60C980DD98EDD3DFFFFFFFFFFFFFFFFF",
];

fn hex_to_bytes(rows: &[&str]) -> Vec<u8> {
    let digits: Vec<u8> = rows
        .iter()
        .flat_map(|row| row.bytes())
        .map(|c| match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        })
        .collect();
    digits.chunks(2).map(|pair| (pair[0] << 4) | pair[1]).collect()
}

/// An ephemeral finite-field Diffie-Hellman key pair (client side).
pub struct FiniteFieldDh {
    method: KexMethod,
    params: BoxedMontyParams,
    modulus: BoxedUint,
    bits: u32,
    secret: BoxedUint,
    /// `e = g^x mod p`, as the content of its `mpint`.
    public: Vec<u8>,
}

impl FiniteFieldDh {
    /// Generates a key pair for `method`, one of the `diffie-hellman-group*` methods.
    pub fn generate(method: KexMethod) -> CryptoResult<Self> {
        let (rows, bits) = match method {
            KexMethod::DhGroup14Sha256 => (MODP_2048, 2048),
            KexMethod::DhGroup16Sha512 => (MODP_4096, 4096),
            KexMethod::DhGroup18Sha512 => (MODP_8192, 8192),
            other => {
                return Err(CryptoError::unsupported(format!(
                    "{other:?} is not a finite-field Diffie-Hellman method"
                )));
            }
        };
        let modulus =
            BoxedUint::from_be_slice(&hex_to_bytes(rows), bits).map_err(|_| CryptoError::unsupported("MODP group"))?;
        let odd = Option::<Odd<BoxedUint>>::from(Odd::new(modulus.clone()))
            .ok_or_else(|| CryptoError::unsupported("MODP group"))?;
        let params = BoxedMontyParams::new_vartime(odd);
        let mut random = Zeroizing::new(vec![0u8; (EXPONENT_BITS / 8) as usize]);
        getrandom::fill(random.as_mut_slice()).map_err(|e| CryptoError::Random { reason: e.to_string() })?;
        // An exponent below 2^512 and above 1: the top bit set keeps it far from the small values.
        random[0] |= 0x80;
        let secret = BoxedUint::from_be_slice(&random, bits).map_err(|_| CryptoError::unsupported("exponent"))?;
        let generator = BoxedMontyForm::new(
            BoxedUint::from_be_slice(&[2], bits).map_err(|_| CryptoError::unsupported("generator"))?,
            &params,
        );
        let e = generator.pow_bounded_exp(&secret, EXPONENT_BITS).retrieve();
        Ok(Self {
            method,
            params,
            modulus,
            bits,
            secret,
            public: mpint_content(&e.to_be_bytes()),
        })
    }

    /// The method (the group and hash).
    pub fn method(&self) -> KexMethod {
        self.method
    }

    /// The content of the `mpint` `e`.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    pub fn init_message(&self) -> KexEcdhInit {
        KexEcdhInit {
            client_public_key: self.public.clone(),
        }
    }

    /// Computes `K = f^x mod p`, rejecting `f` outside `[2, p - 2]` (RFC 4253 section 8).
    pub fn shared_secret(&self, f: &[u8]) -> CryptoResult<SharedSecret> {
        let invalid = |reason: &str| CryptoError::InvalidPublicKey {
            reason: reason.to_owned(),
        };
        if f.first().is_some_and(|&b| b & 0x80 != 0) {
            return Err(invalid("negative f"));
        }
        let start = f.iter().position(|&b| b != 0).unwrap_or(f.len());
        let magnitude = &f[start..];
        if magnitude.len() > (self.bits / 8) as usize {
            return Err(invalid("f larger than the group"));
        }
        let f = BoxedUint::from_be_slice(magnitude, self.bits).map_err(|_| invalid("f larger than the group"))?;
        let two = BoxedUint::from_be_slice(&[2], self.bits).map_err(|_| invalid("f"))?;
        let p_minus_one = self
            .modulus
            .wrapping_sub(&BoxedUint::from_be_slice(&[1], self.bits).map_err(|_| invalid("f"))?);
        if f < two || f >= p_minus_one {
            return Err(invalid("f outside [2, p - 2]"));
        }
        let k = BoxedMontyForm::new(f, &self.params)
            .pow_bounded_exp(&self.secret, EXPONENT_BITS)
            .retrieve();
        let bytes = Zeroizing::new(k.to_be_bytes());
        Ok(SharedSecret::from_unsigned_be(&bytes))
    }

    /// Client side: checks the server's `SSH_MSG_KEXDH_REPLY` and computes `K` and `H`.
    pub fn client_finish(
        &self,
        transcript: &Transcript<'_>,
        reply: &KexEcdhReply,
        host_key_algorithm: &str,
    ) -> CryptoResult<(HostKey, KexOutput)> {
        let shared_secret = self.shared_secret(&reply.server_public_key)?;
        ecdh_client_finish(
            self.method.hash(),
            transcript,
            reply,
            host_key_algorithm,
            &self.public,
            shared_secret,
        )
    }
}

impl Drop for FiniteFieldDh {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

impl fmt::Debug for FiniteFieldDh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiniteFieldDh")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// The content of the `mpint` of an unsigned big-endian integer: minimal, with a zero byte when the top bit
/// is set.
fn mpint_content(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let magnitude = &bytes[start..];
    let mut out = Vec::with_capacity(magnitude.len() + 1);
    if magnitude.first().is_some_and(|&b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(magnitude);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_are_well_formed() {
        for (rows, bits) in [(MODP_2048, 2048), (MODP_4096, 4096), (MODP_8192, 8192)] {
            let bytes = hex_to_bytes(rows);
            assert_eq!(bytes.len() * 8, bits);
            // RFC 3526: every group starts with 64 one bits and the 0xC90FDAA2 of pi, and ends with 64 one bits.
            assert_eq!(
                &bytes[..12],
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, 0xda, 0xa2]
            );
            assert!(bytes[bytes.len() - 8..].iter().all(|&b| b == 0xff));
        }
    }

    #[test]
    fn agreement_and_range_checks() {
        // group14 only: the larger groups are slow in debug builds.
        let a = FiniteFieldDh::generate(KexMethod::DhGroup14Sha256).unwrap();
        let b = FiniteFieldDh::generate(KexMethod::DhGroup14Sha256).unwrap();
        assert_eq!(
            a.shared_secret(b.public_key()).unwrap(),
            b.shared_secret(a.public_key()).unwrap()
        );
        assert!(a.shared_secret(&[1]).is_err());
        assert!(a.shared_secret(&[]).is_err());
        assert!(a.shared_secret(&[0x80]).is_err());
        let p = mpint_content(&hex_to_bytes(MODP_2048));
        assert!(a.shared_secret(&p).is_err());
        assert!(!format!("{a:?}").contains("secret"));
        assert!(FiniteFieldDh::generate(KexMethod::Curve25519Sha256).is_err());
    }
}
