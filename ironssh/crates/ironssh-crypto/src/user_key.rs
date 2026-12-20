//! User keys for `publickey` authentication ([RFC 4252] section 7): OpenSSH private keys parsed by picky.
//!
//! [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252#section-7

use core::fmt;

use ironssh_core::{Mpint, ReadCursor, WriteBuf};
use picky::hash::HashAlgorithm;
use picky::signature::SignatureAlgorithm;
use picky::ssh::SshPrivateKey;
use picky::ssh::encode::SshComplexTypeEncode as _;
use picky::ssh::private_key::SshBasePrivateKey;

use crate::host_key::{RSA_SHA2_256, RSA_SHA2_512, SSH_ED25519, SSH_RSA};
use crate::{CryptoError, CryptoResult};

pub const ECDSA_SHA2_NISTP256: &str = "ecdsa-sha2-nistp256";
pub const ECDSA_SHA2_NISTP384: &str = "ecdsa-sha2-nistp384";

/// A private key for user authentication. `Debug` shows the key type and public key fingerprint only.
#[derive(Clone, PartialEq, Eq)]
pub struct UserKey {
    key: SshPrivateKey,
    key_type: &'static str,
    public_key: Vec<u8>,
}

impl UserKey {
    /// Parses an OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`), decrypting it with `passphrase`
    /// when it is encrypted.
    pub fn from_openssh(pem: &str, passphrase: Option<&str>) -> CryptoResult<Self> {
        let key = SshPrivateKey::from_pem_str(pem, passphrase.map(str::to_owned))
            .map_err(|e| CryptoError::InvalidUserKey { reason: e.to_string() })?;
        Self::from_picky(key)
    }

    /// Wraps a key picky already holds (generated or parsed elsewhere).
    pub fn from_picky(key: SshPrivateKey) -> CryptoResult<Self> {
        let mut public_key = Vec::new();
        key.public_key()
            .inner_key
            .encode(&mut public_key)
            .map_err(|e| CryptoError::InvalidUserKey { reason: e.to_string() })?;
        let key_type = match ReadCursor::new(&public_key).read_utf8().map_err(CryptoError::Decode)? {
            SSH_ED25519 => SSH_ED25519,
            SSH_RSA => SSH_RSA,
            ECDSA_SHA2_NISTP256 => ECDSA_SHA2_NISTP256,
            ECDSA_SHA2_NISTP384 => ECDSA_SHA2_NISTP384,
            other => return Err(CryptoError::unsupported(format!("user key type {other}"))),
        };
        Ok(Self {
            key,
            key_type,
            public_key,
        })
    }

    /// The key type (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ...).
    pub fn key_type(&self) -> &'static str {
        self.key_type
    }

    /// The public key blob, as sent in the authentication request.
    pub fn public_key_blob(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key in `authorized_keys` form (`<type> <base64> <comment>`).
    pub fn authorized_key_line(&self) -> CryptoResult<String> {
        self.key
            .public_key()
            .to_string()
            .map(|line| line.trim_end().to_owned())
            .map_err(|e| CryptoError::InvalidUserKey { reason: e.to_string() })
    }

    /// The signature algorithm to use, given the server's `server-sig-algs` when it sent them. RSA keys use
    /// `rsa-sha2-512` or `rsa-sha2-256`, never SHA-1 `ssh-rsa`.
    pub fn signature_algorithm(&self, server_sig_algs: Option<&ironssh_core::NameList>) -> &'static str {
        if self.key_type != SSH_RSA {
            return self.key_type;
        }
        match server_sig_algs {
            Some(algs) if algs.contains(RSA_SHA2_512) => RSA_SHA2_512,
            _ => RSA_SHA2_256,
        }
    }

    /// Signs `data` with `algorithm` and returns the signature blob (`string algorithm, string signature`).
    pub fn sign(&self, algorithm: &str, data: &[u8]) -> CryptoResult<Vec<u8>> {
        let (signature_algorithm, private_key) = match (self.key.base_key(), algorithm) {
            (SshBasePrivateKey::Ed(key), SSH_ED25519) => (SignatureAlgorithm::Ed25519, key),
            (SshBasePrivateKey::Rsa(key), RSA_SHA2_256) => {
                (SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256), key)
            }
            (SshBasePrivateKey::Rsa(key), RSA_SHA2_512) => {
                (SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_512), key)
            }
            (SshBasePrivateKey::Ec(key), ECDSA_SHA2_NISTP256) if self.key_type == algorithm => {
                (SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256), key)
            }
            (SshBasePrivateKey::Ec(key), ECDSA_SHA2_NISTP384) if self.key_type == algorithm => {
                (SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_384), key)
            }
            _ => {
                return Err(CryptoError::unsupported(format!(
                    "signature algorithm {algorithm} with a {} key",
                    self.key_type
                )));
            }
        };
        let signature = signature_algorithm
            .sign(data, private_key)
            .map_err(|e| CryptoError::Sign { reason: e.to_string() })?;
        let signature = if matches!(signature_algorithm, SignatureAlgorithm::Ecdsa(_)) {
            ecdsa_der_to_ssh(&signature)?
        } else {
            signature
        };
        let mut dst = WriteBuf::new();
        dst.write_utf8(algorithm)?;
        dst.write_string(&signature)?;
        Ok(dst.into_inner())
    }
}

impl fmt::Debug for UserKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fingerprint = HashAlgorithm::SHA2_256.digest(&self.public_key);
        f.debug_struct("UserKey")
            .field("key_type", &self.key_type)
            .field("public_key_sha256", &fingerprint)
            .finish_non_exhaustive()
    }
}

/// Reads one DER element with tag `tag`, returning its contents.
fn der_element<'a>(src: &mut &'a [u8], tag: u8) -> CryptoResult<&'a [u8]> {
    let invalid = || CryptoError::Sign {
        reason: "malformed ECDSA signature".to_owned(),
    };
    let (&found, rest) = src.split_first().ok_or_else(invalid)?;
    let (&first, mut rest) = rest.split_first().ok_or_else(invalid)?;
    if found != tag {
        return Err(invalid());
    }
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 2 || rest.len() < count {
            return Err(invalid());
        }
        let len = rest[..count].iter().fold(0usize, |acc, &b| acc << 8 | usize::from(b));
        rest = &rest[count..];
        len
    };
    if rest.len() < len {
        return Err(invalid());
    }
    let (contents, rest) = rest.split_at(len);
    *src = rest;
    Ok(contents)
}

/// Converts a DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) to the SSH form (`mpint r, mpint s`,
/// [RFC 5656] section 3.1.2).
///
/// [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-3.1.2
fn ecdsa_der_to_ssh(der: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut src = der;
    let mut sequence = der_element(&mut src, 0x30)?;
    let r = der_element(&mut sequence, 0x02)?;
    let s = der_element(&mut sequence, 0x02)?;
    let mut dst = WriteBuf::new();
    dst.write_mpint(&Mpint::from_twos_complement_be(r))?;
    dst.write_mpint(&Mpint::from_twos_complement_be(s))?;
    Ok(dst.into_inner())
}

#[cfg(test)]
mod tests {
    use picky::key::EcCurve;

    use super::*;

    fn generated(kind: &str) -> UserKey {
        let key = match kind {
            "ed25519" => SshPrivateKey::generate_ed25519(None, Some("test".to_owned())).unwrap(),
            "rsa" => SshPrivateKey::generate_rsa(2048, None, Some("test".to_owned())).unwrap(),
            "p256" => SshPrivateKey::generate_ec(EcCurve::NistP256, None, Some("test".to_owned())).unwrap(),
            _ => SshPrivateKey::generate_ec(EcCurve::NistP384, None, Some("test".to_owned())).unwrap(),
        };
        // Through the PEM form, as a key file would be read.
        UserKey::from_openssh(&key.to_string().unwrap(), None).unwrap()
    }

    #[test]
    fn sign_and_verify_through_host_key_code() {
        // `HostKey` verifies Ed25519, RSA and ECDSA signatures with the same blob formats.
        for (kind, algorithms) in [
            ("ed25519", &[SSH_ED25519][..]),
            ("rsa", &[RSA_SHA2_256, RSA_SHA2_512][..]),
            ("p256", &[ECDSA_SHA2_NISTP256][..]),
            ("p384", &[ECDSA_SHA2_NISTP384][..]),
        ] {
            let key = generated(kind);
            let host_key = crate::HostKey::parse(key.public_key_blob()).unwrap();
            for &algorithm in algorithms {
                let signature = key.sign(algorithm, b"data to sign").unwrap();
                host_key.verify(algorithm, b"data to sign", &signature).unwrap();
                assert!(host_key.verify(algorithm, b"other data", &signature).is_err());
            }
            assert!(key.sign("ssh-rsa", b"x").is_err() || key.key_type() != SSH_RSA);
        }
    }

    #[test]
    fn ecdsa_signature_shape() {
        for (kind, key_type) in [("p256", ECDSA_SHA2_NISTP256), ("p384", ECDSA_SHA2_NISTP384)] {
            let key = generated(kind);
            assert_eq!(key.key_type(), key_type);
            assert_eq!(key.signature_algorithm(None), key_type);
            let blob = key.sign(key_type, b"data").unwrap();
            let mut cursor = ReadCursor::new(&blob);
            assert_eq!(cursor.read_utf8().unwrap(), key_type);
            let inner = cursor.read_string().unwrap();
            let mut inner = ReadCursor::new(inner);
            let r = inner.read_mpint().unwrap();
            let s = inner.read_mpint().unwrap();
            assert!(!r.is_negative() && !s.is_negative());
            assert!(inner.read_remaining().is_empty());
        }
    }

    #[test]
    fn rsa_algorithm_follows_server_sig_algs() {
        let key = generated("rsa");
        assert_eq!(key.signature_algorithm(None), RSA_SHA2_256);
        let algs = ironssh_core::NameList::from(["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"]);
        assert_eq!(key.signature_algorithm(Some(&algs)), RSA_SHA2_512);
        assert!(key.authorized_key_line().unwrap().starts_with("ssh-rsa AAAA"));
        assert!(!format!("{key:?}").contains("PRIVATE"));
    }

    #[test]
    fn encrypted_key_needs_its_passphrase() {
        let key = SshPrivateKey::generate_ed25519(Some("secret".to_owned()), None).unwrap();
        let pem = key.to_string().unwrap();
        assert!(UserKey::from_openssh(&pem, None).is_err());
        assert!(UserKey::from_openssh(&pem, Some("wrong")).is_err());
        assert_eq!(
            UserKey::from_openssh(&pem, Some("secret")).unwrap().key_type(),
            SSH_ED25519
        );
    }

    #[test]
    fn der_conversion() {
        // r = 0x80 (needs a leading zero in DER and in the mpint), s = 1.
        let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01];
        assert_eq!(
            ecdsa_der_to_ssh(&der).unwrap(),
            [0, 0, 0, 2, 0x00, 0x80, 0, 0, 0, 1, 0x01]
        );
        assert!(ecdsa_der_to_ssh(&der[..5]).is_err());
    }
}
