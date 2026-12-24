#![doc = include_str!("../README.md")]

pub mod cipher;
mod error;
pub mod host_key;
pub mod kdf;
pub mod kex;
mod kex_dh;
mod kex_hybrid;
mod key_file;
pub mod user_key;

pub use cipher::{CipherAlgorithm, DirectionAlgorithms, MacAlgorithm, PacketOpener, PacketSealer};
pub use error::{CryptoError, CryptoResult};
pub use host_key::HostKey;
pub use kdf::{DirectionKeys, KeySizes, SessionKeys, derive_key};
pub use kex::{Curve25519, EcdhExchange, KexHash, KexMethod, KexOutput, NistEcdh, SharedSecret, Transcript};
pub use kex_dh::FiniteFieldDh;
pub use key_file::{KeyFileFormat, PublicKeyFormat, UserKeyKind};
pub use user_key::{UserCertificate, UserCertificateOptions, UserKey};

#[cfg(test)]
mod test_util {
    /// Parses a hex string, ignoring whitespace.
    pub(crate) fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
}
