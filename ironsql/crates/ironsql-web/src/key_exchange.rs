//! The browser's TLS crypto provider: `rustls-rustcrypto` with the post-quantum key exchange [`X25519MLKEM768`]
//! first, which it does not have.
//!
//! `X25519MLKEM768` ([RFC 10024], group 0x11EC) runs ML-KEM-768 ([FIPS 203]) and X25519 and uses
//! both secrets, so the session stays secret if either holds. ML-KEM comes first everywhere:
//!
//! - client share: the encapsulation key (1184 bytes), then the X25519 public key (32 bytes);
//! - server share: the ciphertext (1088 bytes), then the X25519 public key;
//! - secret: the ML-KEM shared secret (32 bytes), then the X25519 one.
//!
//! The client offers its X25519 share alone too (rustls's `hybrid_component`), so a server without the hybrid
//! takes that one without another round trip.
//!
//! It exists in TLS 1.3 only, so with SQL Server only over TDS 8.0 (`Encrypt=Strict`).
//!
//! Secrets are zeroized once used, but for the copies the compiler makes when it moves them.
//!
//! This module stands on its own: it needs only rustls, rustls-rustcrypto, ml-kem, getrandom and zeroize.
//!
//! [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024
//! [FIPS 203]: https://csrc.nist.gov/pubs/fips/203/final

use std::sync::OnceLock;

use ml_kem::{Decapsulate as _, KeyExport as _, MlKem768};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::{Zeroize, Zeroizing};

type DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;
type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// `rustls_rustcrypto::provider()` with `X25519MLKEM768` as its preferred group.
pub fn provider() -> CryptoProvider {
    // rustls takes its groups as `&'static`; one is enough for every provider.
    static HYBRID: OnceLock<X25519MlKem768> = OnceLock::new();

    let mut provider = rustls_rustcrypto::provider();
    let x25519 = provider
        .kx_groups
        .iter()
        .copied()
        .find(|group| group.name() == NamedGroup::X25519);
    if let Some(x25519) = x25519 {
        provider
            .kx_groups
            .insert(0, HYBRID.get_or_init(|| X25519MlKem768 { x25519 }));
    }
    provider
}

/// The `X25519MLKEM768` group, on another provider's X25519.
#[derive(Debug)]
struct X25519MlKem768 {
    x25519: &'static dyn SupportedKxGroup,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decapsulation_key = DecapsulationKey::from_seed(*random::<ml_kem::Seed>()?);
        let x25519 = self.x25519.start()?;
        let mut share = decapsulation_key.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(x25519.pub_key());
        Ok(Box::new(Active {
            decapsulation_key: Box::new(decapsulation_key),
            x25519,
            share,
        }))
    }

    /// The server's side. (The trait's default is for a Diffie-Hellman exchange, which a KEM is not.)
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (key, client_x25519) = split(client_share, ENCAPSULATION_KEY_LEN)?;
        let key = ml_kem::Key::<EncapsulationKey>::try_from(key).map_err(|_| INVALID_KEY_SHARE)?;
        let key = EncapsulationKey::new(&key).map_err(|_| INVALID_KEY_SHARE)?;
        let (ciphertext, secret) = key.encapsulate_deterministic(&*random::<ml_kem::B32>()?);
        let secret = Zeroizing::new(secret);

        let x25519 = self.x25519.start_and_complete(client_x25519)?;
        let mut share = ciphertext.to_vec();
        share.extend_from_slice(&x25519.pub_key);
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share,
            secret: combine(&secret, &contributory(x25519.secret)?),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    decapsulation_key: Box<DecapsulationKey>,
    x25519: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, server_x25519) = split(server_share, CIPHERTEXT_LEN)?;
        let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| INVALID_KEY_SHARE)?;
        let x25519 = contributory(self.x25519.complete(server_x25519)?)?;
        let ml_kem = Zeroizing::new(self.decapsulation_key.decapsulate(&ciphertext));
        Ok(combine(&ml_kem, &x25519))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.x25519.group(), self.x25519.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        contributory(self.x25519.complete(server_share)?)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// The ML-KEM part of a share, of `ml_kem_len` bytes, and its X25519 part.
fn split(share: &[u8], ml_kem_len: usize) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != ml_kem_len + X25519_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    share.split_at_checked(ml_kem_len).ok_or(INVALID_KEY_SHARE)
}

fn combine(ml_kem: &[u8], x25519: &SharedSecret) -> SharedSecret {
    SharedSecret::from([ml_kem, x25519.secret_bytes()].concat())
}

/// Refuses the all-zero X25519 secret of a low-order public key, as [RFC 8446] 7.4.2 requires: rustls-rustcrypto does
/// not check.
///
/// [RFC 8446]: https://www.rfc-editor.org/rfc/rfc8446
fn contributory(secret: SharedSecret) -> Result<SharedSecret, Error> {
    if secret.secret_bytes().iter().fold(0, |all, byte| all | byte) == 0 {
        return Err(INVALID_KEY_SHARE);
    }
    Ok(secret)
}

fn random<T: Default + AsMut<[u8]> + Zeroize>() -> Result<Zeroizing<T>, Error> {
    let mut bytes = Zeroizing::new(T::default());
    getrandom4::fill((*bytes).as_mut()).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(bytes)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn hybrid() -> &'static dyn SupportedKxGroup {
        provider().kx_groups[0]
    }

    /// Against rustls's own hybrid (aws-lc-rs), as the client and as the server: the same layout and secrets.
    #[test]
    fn agrees_with_aws_lc_rs() {
        let other = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        assert_eq!(hybrid().name(), other.name());
        for (client, server) in [(hybrid(), other), (other, hybrid())] {
            let active = client.start().unwrap();
            assert_eq!(active.pub_key().len(), ENCAPSULATION_KEY_LEN + X25519_LEN);
            let (group, x25519) = active.hybrid_component().unwrap();
            assert_eq!(group, NamedGroup::X25519);
            assert_eq!(&active.pub_key()[ENCAPSULATION_KEY_LEN..], x25519);
            let done = server.start_and_complete(active.pub_key()).unwrap();
            assert_eq!(done.group, NamedGroup::X25519MLKEM768);
            assert_eq!(done.pub_key.len(), CIPHERTEXT_LEN + X25519_LEN);
            let secret = active.complete(&done.pub_key).unwrap();
            assert_eq!(secret.secret_bytes().len(), 64);
            assert_eq!(secret.secret_bytes(), done.secret.secret_bytes());
        }
    }

    /// The X25519 half alone, for a server without the hybrid.
    #[test]
    fn x25519_component_agrees() {
        let active = hybrid().start().unwrap();
        let share = active.hybrid_component().unwrap().1.to_vec();
        let done = rustls::crypto::aws_lc_rs::kx_group::X25519
            .start_and_complete(&share)
            .unwrap();
        let secret = active.complete_hybrid_component(&done.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), done.secret.secret_bytes());
    }

    /// Shares of a wrong length, an encapsulation key out of range, and X25519 points of low order.
    #[test]
    fn refuses_bad_shares() {
        for len in [0, 32, CIPHERTEXT_LEN, CIPHERTEXT_LEN + 31, CIPHERTEXT_LEN + 33] {
            assert!(hybrid().start().unwrap().complete(&vec![1; len]).is_err(), "{len}");
        }
        for len in [0, 32, ENCAPSULATION_KEY_LEN, ENCAPSULATION_KEY_LEN + 33] {
            assert!(hybrid().start_and_complete(&vec![1; len]).is_err(), "{len}");
        }
        assert!(
            hybrid()
                .start_and_complete(&[0xFF; ENCAPSULATION_KEY_LEN + X25519_LEN])
                .is_err()
        );
        let mut low_order = hybrid().start().unwrap().pub_key().to_vec();
        low_order[ENCAPSULATION_KEY_LEN..].fill(0);
        assert!(hybrid().start_and_complete(&low_order).is_err());
        let zero = [0; CIPHERTEXT_LEN + X25519_LEN];
        assert!(hybrid().start().unwrap().complete(&zero).is_err());
        assert!(
            hybrid()
                .start()
                .unwrap()
                .complete_hybrid_component(&[0; X25519_LEN])
                .is_err()
        );
    }
}
