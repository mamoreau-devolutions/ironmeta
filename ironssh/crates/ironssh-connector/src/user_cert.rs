//! Checking an OpenSSH user certificate presented for `publickey`, as sshd does with `TrustedUserCAKeys`.

use core::fmt;

use ironssh_crypto::HostKey;

/// Why [`check_user_certificate`] refused a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserCertificateError {
    /// The blob does not parse, or the CA's signature over the certificate does not verify.
    Malformed,
    /// A plain key, not a certificate.
    NotACertificate,
    /// A host certificate.
    HostCertificate,
    /// Signed by a CA that is not trusted.
    UntrustedCa,
    /// Not yet or no longer valid.
    OutsideValidity,
    /// The user is not among the certificate's principals (a certificate without principals is refused).
    Principal,
    /// A critical option the caller does not honour (OpenSSH defines `force-command`, `source-address` and
    /// `verify-required`).
    CriticalOption(String),
}

impl fmt::Display for UserCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed certificate or bad CA signature"),
            Self::NotACertificate => f.write_str("not a certificate"),
            Self::HostCertificate => f.write_str("a host certificate"),
            Self::UntrustedCa => f.write_str("certificate signed by an untrusted CA"),
            Self::OutsideValidity => f.write_str("certificate outside its validity period"),
            Self::Principal => f.write_str("the user is not a principal of the certificate"),
            Self::CriticalOption(name) => write!(f, "unsupported critical option `{name}`"),
        }
    }
}

impl core::error::Error for UserCertificateError {}

/// Checks the user certificate `public_key` (the key blob of a `publickey` request) for a login as `user` at
/// `now` (seconds since the Unix epoch): the CA signature, a CA among `trusted_ca_keys` (plain public key
/// blobs), the validity period, `user` among the principals, and only critical options listed in
/// `honoured_options`, which the caller then enforces. The request's own signature is checked apart, with
/// the certified key. Returns the parsed key, whose [`HostKey::certificate`] holds the extensions.
pub fn check_user_certificate(
    public_key: &[u8],
    user: &str,
    trusted_ca_keys: &[Vec<u8>],
    honoured_options: &[&str],
    now: u64,
) -> Result<HostKey, UserCertificateError> {
    let key = HostKey::parse(public_key).map_err(|_| UserCertificateError::Malformed)?;
    let certificate = key.certificate().ok_or(UserCertificateError::NotACertificate)?;
    if certificate.is_host() {
        return Err(UserCertificateError::HostCertificate);
    }
    if !trusted_ca_keys.iter().any(|ca| ca.as_slice() == certificate.ca_key()) {
        return Err(UserCertificateError::UntrustedCa);
    }
    if !certificate.is_valid_at(now) {
        return Err(UserCertificateError::OutsideValidity);
    }
    if !certificate.principals().iter().any(|principal| principal == user) {
        return Err(UserCertificateError::Principal);
    }
    if let Some((name, _)) = certificate
        .critical_options()
        .iter()
        .find(|(name, _)| !honoured_options.contains(&name.as_str()))
    {
        return Err(UserCertificateError::CriticalOption(name.clone()));
    }
    Ok(key)
}

/// Seconds since the Unix epoch, 0 if the clock is before it.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use picky::ssh::SshPrivateKey;
    use picky::ssh::certificate::{SshCertKeyType, SshCertType, SshCertificateBuilder};

    use super::*;

    fn certificate(ca: &SshPrivateKey, cert_type: SshCertType, principals: &[&str]) -> Vec<u8> {
        let key = SshPrivateKey::generate_ed25519(None, None).expect("key");
        let builder = SshCertificateBuilder::init();
        builder.cert_key_type(SshCertKeyType::SshEd25519V01);
        builder.key(key.public_key().clone());
        builder.cert_type(cert_type);
        builder.key_id("id".to_owned());
        builder.principals(principals.iter().map(|p| (*p).to_owned()).collect());
        builder.valid_after(100u64);
        builder.valid_before(200u64);
        builder.signature_key(ca.clone());
        let line = builder.build().expect("certificate").to_string().expect("encode");
        base64::engine::general_purpose::STANDARD
            .decode(line.split_whitespace().nth(1).expect("blob"))
            .expect("base64")
    }

    fn blob(key: &SshPrivateKey) -> Vec<u8> {
        let line = key.public_key().to_string().expect("encode");
        base64::engine::general_purpose::STANDARD
            .decode(line.split_whitespace().nth(1).expect("blob"))
            .expect("base64")
    }

    #[test]
    fn checks() {
        let ca = SshPrivateKey::generate_ed25519(None, None).expect("key");
        let trusted = [blob(&ca)];
        let cert = certificate(&ca, SshCertType::Client, &["alice"]);
        let check = |cert: &[u8], user, now| check_user_certificate(cert, user, &trusted, &[], now);
        assert!(check(&cert, "alice", 150).is_ok());
        assert_eq!(check(&cert, "bob", 150).err(), Some(UserCertificateError::Principal));
        assert_eq!(
            check(&cert, "alice", 200).err(),
            Some(UserCertificateError::OutsideValidity)
        );
        assert_eq!(
            check(&cert, "alice", 99).err(),
            Some(UserCertificateError::OutsideValidity)
        );
        let no_principals = certificate(&ca, SshCertType::Client, &[]);
        assert_eq!(
            check(&no_principals, "alice", 150).err(),
            Some(UserCertificateError::Principal)
        );
        let host = certificate(&ca, SshCertType::Host, &["alice"]);
        assert_eq!(
            check(&host, "alice", 150).err(),
            Some(UserCertificateError::HostCertificate)
        );
        let other_ca = SshPrivateKey::generate_ed25519(None, None).expect("key");
        let untrusted = certificate(&other_ca, SshCertType::Client, &["alice"]);
        assert_eq!(
            check(&untrusted, "alice", 150).err(),
            Some(UserCertificateError::UntrustedCa)
        );
        assert_eq!(
            check(&trusted[0], "alice", 150).err(),
            Some(UserCertificateError::NotACertificate)
        );
        let mut tampered = cert;
        let middle = tampered.len() / 2;
        tampered[middle] ^= 1;
        assert_eq!(
            check(&tampered, "alice", 150).err(),
            Some(UserCertificateError::Malformed)
        );
    }
}
