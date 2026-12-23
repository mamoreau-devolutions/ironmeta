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
/// the certified key. Returns the parsed key, whose [`HostKey::certificate`] holds the extensions: the login may do
/// only what they permit (`permit-pty`, `permit-port-forwarding`, `permit-agent-forwarding`,
/// `permit-X11-forwarding`), which is for the caller to see to as well.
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

    /// Round 3 bug: any certificate type but 2 (host) passed for a user certificate; only 1 is one.
    #[test]
    fn unknown_certificate_types_are_refused() {
        use crate::{HostKey, UserCertificateOptions, UserKey};

        let (ca, subject) = (
            UserKey::generate_ed25519().expect("key"),
            UserKey::generate_ed25519().expect("key"),
        );
        let options = UserCertificateOptions::new("id", vec!["user".to_owned()], 1_800_000_000, 600);
        let line = ca.sign_user_certificate(&subject, &options).expect("issue");
        let mut blob = subject
            .with_certificate(&line)
            .expect("attach")
            .certificate()
            .expect("certificate")
            .blob()
            .to_vec();
        // The type follows the algorithm name, the nonce, the Ed25519 key and the serial number.
        let mut at = 0;
        for _ in 0..3 {
            at += 4 + u32::from_be_bytes(blob[at..at + 4].try_into().expect("length")) as usize;
        }
        at += 8;
        assert_eq!(blob[at..at + 4], [0, 0, 0, 1]);
        // Signed again by the CA, so that only the type is wrong.
        let signature_len = 4 + 4 + "ssh-ed25519".len() + 4 + 64;
        blob.truncate(blob.len() - signature_len);
        for (kind, accepted) in [(1u8, true), (0, false), (3, false)] {
            blob[at + 3] = kind;
            let signature = ca.sign("ssh-ed25519", &blob).expect("sign");
            let mut signed = blob.clone();
            signed.extend(u32::try_from(signature.len()).expect("length").to_be_bytes());
            signed.extend(&signature);
            assert_eq!(HostKey::parse(&signed).is_ok(), accepted, "type {kind}");
        }
    }

    /// Certificates issued by `UserKey::sign_user_certificate`, with Ed25519 and RSA CAs and subjects, pass
    /// the server's check; principals, validity and critical options are as asked.
    #[test]
    fn issued_certificates() {
        use crate::{UserCertificateOptions, UserKey};

        let rsa = || UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).expect("rsa")).expect("key");
        let ed = || UserKey::generate_ed25519().expect("key");
        let decode = |line: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(line.split_whitespace().nth(1).expect("blob"))
                .expect("base64")
        };
        let now = 1_800_000_000;
        for (ca, subject) in [(ed(), ed()), (rsa(), ed()), (ed(), rsa())] {
            let trusted = [ca.public_key_blob().to_vec()];
            let options = UserCertificateOptions::new("session-1", vec!["user".to_owned()], now, 600);
            let line = ca.sign_user_certificate(&subject, &options).expect("issue");
            let certified = subject.clone().with_certificate(&line).expect("attach");
            let certificate = certified.certificate().expect("certificate");
            assert_eq!(certificate.key_id(), "session-1");
            assert_eq!(certificate.validity(), (now - 300, now + 600));
            let blob = decode(&line);
            assert_eq!(blob, certificate.blob());
            assert!(check_user_certificate(&blob, "user", &trusted, &[], now).is_ok());
            assert_eq!(
                check_user_certificate(&blob, "root", &trusted, &[], now).err(),
                Some(UserCertificateError::Principal)
            );
            assert_eq!(
                check_user_certificate(&blob, "user", &trusted, &[], now + 601).err(),
                Some(UserCertificateError::OutsideValidity)
            );
            assert_eq!(
                check_user_certificate(&blob, "user", &[subject.public_key_blob().to_vec()], &[], now).err(),
                Some(UserCertificateError::UntrustedCa)
            );
        }

        let ca = ed();
        let trusted = [ca.public_key_blob().to_vec()];
        let mut options = UserCertificateOptions::new("forced", vec!["user".to_owned()], now, 600);
        options.force_command = Some("uptime".to_owned());
        options.permit_all = false;
        let blob = decode(&ca.sign_user_certificate(&ed(), &options).expect("issue"));
        assert_eq!(
            check_user_certificate(&blob, "user", &trusted, &[], now).err(),
            Some(UserCertificateError::CriticalOption("force-command".to_owned()))
        );
        assert!(check_user_certificate(&blob, "user", &trusted, &["force-command"], now).is_ok());
    }
}
