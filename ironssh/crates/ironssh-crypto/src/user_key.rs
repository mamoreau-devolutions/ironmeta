//! User keys for `publickey` authentication ([RFC 4252] section 7): OpenSSH private keys parsed by picky.
//!
//! [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252#section-7

use core::fmt;

use base64::Engine as _;
use ironssh_core::{Mpint, ReadCursor, WriteBuf};
use picky::hash::HashAlgorithm;
use picky::signature::SignatureAlgorithm;
use picky::ssh::SshPrivateKey;
use picky::ssh::encode::SshComplexTypeEncode as _;
use picky::ssh::private_key::SshBasePrivateKey;

use crate::host_key::{CERT_SUFFIX, HostKey, RSA_SHA2_256, RSA_SHA2_512, SSH_CERT_TYPE_USER, SSH_ED25519, SSH_RSA};
use crate::{CryptoError, CryptoResult};

pub const ECDSA_SHA2_NISTP256: &str = "ecdsa-sha2-nistp256";
pub const ECDSA_SHA2_NISTP384: &str = "ecdsa-sha2-nistp384";
pub const ECDSA_SHA2_NISTP521: &str = "ecdsa-sha2-nistp521";

/// An OpenSSH user certificate (`PROTOCOL.certkeys`) attached to a [`UserKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCertificate {
    blob: Vec<u8>,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
}

impl UserCertificate {
    /// The certificate blob, sent as the public key of the authentication request.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The user names the certificate is valid for; empty means any.
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Validity, in seconds since the Unix epoch (`valid_before` is `u64::MAX` when it never expires).
    pub fn validity(&self) -> (u64, u64) {
        (self.valid_after, self.valid_before)
    }
}

/// What a user certificate issued with [`UserKey::sign_user_certificate`] says
/// (`PROTOCOL.certkeys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCertificateOptions {
    /// Shown in the server's logs.
    pub key_id: String,
    /// The user names the certificate is valid for. Empty means any user: OpenSSH's sshd then refuses it
    /// unless `AuthorizedPrincipalsFile` says otherwise, so name them.
    pub principals: Vec<String>,
    /// Validity, in seconds since the Unix epoch.
    pub valid_after: u64,
    pub valid_before: u64,
    pub serial: u64,
    /// The `force-command` critical option: the only command the certificate may run.
    pub force_command: Option<String>,
    /// The `source-address` critical option: comma-separated addresses or CIDR blocks it may come from.
    pub source_address: Option<String>,
    /// `permit-pty`, `permit-port-forwarding`, `permit-agent-forwarding`, `permit-X11-forwarding` and
    /// `permit-user-rc`, as `ssh-keygen` sets them by default; `false` leaves all five out (and `permit-pty`
    /// out means no terminal).
    pub permit_all: bool,
}

impl UserCertificateOptions {
    /// A certificate for `principals`, valid from 5 minutes before `now` (clock skew) for `lifetime` seconds,
    /// with the default extensions.
    pub fn new(key_id: impl Into<String>, principals: Vec<String>, now: u64, lifetime: u64) -> Self {
        Self {
            key_id: key_id.into(),
            principals,
            valid_after: now.saturating_sub(300),
            valid_before: now.saturating_add(lifetime),
            serial: 0,
            force_command: None,
            source_address: None,
            permit_all: true,
        }
    }
}

/// A private key for user authentication, with an optional certificate. `Debug` shows the key type and
/// public key fingerprint only.
#[derive(Clone, PartialEq, Eq)]
pub struct UserKey {
    key: SshPrivateKey,
    key_type: &'static str,
    public_key: Vec<u8>,
    certificate: Option<UserCertificate>,
}

impl UserKey {
    /// Parses an OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`), decrypting it with `passphrase`
    /// when it is encrypted: with `aes256-ctr` (what `ssh-keygen` uses) or `aes256-cbc`. Other ciphers are
    /// refused; `ssh-keygen -p -Z aes256-ctr` changes a key's.
    pub fn from_openssh(pem: &str, passphrase: Option<&str>) -> CryptoResult<Self> {
        let invalid = |reason: &str| CryptoError::InvalidUserKey {
            reason: reason.to_owned(),
        };
        let is_encrypted = check_private_key_file(pem)?;
        if is_encrypted && passphrase.is_none() {
            return Err(invalid("the key needs a passphrase"));
        }
        let key = SshPrivateKey::from_pem_str(pem, passphrase.map(str::to_owned)).map_err(|e| {
            if is_encrypted {
                invalid("the file is damaged, or the passphrase is wrong")
            } else {
                invalid(&e.to_string())
            }
        })?;
        Self::from_picky(key)
    }

    /// The comment of the key, which its file holds.
    pub fn comment(&self) -> &str {
        &self.key.comment
    }

    #[must_use]
    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.key.comment = comment.into();
        self
    }

    /// A new random Ed25519 key, such as a one-session key to certify with [`Self::sign_user_certificate`].
    pub fn generate_ed25519() -> CryptoResult<Self> {
        let key = SshPrivateKey::generate_ed25519(None, None)
            .map_err(|e| CryptoError::InvalidUserKey { reason: e.to_string() })?;
        Self::from_picky(key)
    }

    pub(crate) fn picky_key(&self) -> &SshPrivateKey {
        &self.key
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
            ECDSA_SHA2_NISTP521 => ECDSA_SHA2_NISTP521,
            other => return Err(CryptoError::unsupported(format!("user key type {other}"))),
        };
        Ok(Self {
            key,
            key_type,
            public_key,
            certificate: None,
        })
    }

    /// Attaches an OpenSSH user certificate for this key, from its `-cert.pub` file (`<type> <base64>
    /// [comment]`). The certificate must be a user (not host) certificate of this very key; the server checks
    /// the CA signature, the principals and the validity.
    pub fn with_certificate(mut self, line: &str) -> CryptoResult<Self> {
        let invalid = |reason: String| CryptoError::InvalidUserKey { reason };
        let encoded = line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| invalid("no base64 field in the certificate line".to_owned()))?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| invalid(e.to_string()))?;
        let Some(plain_type) = ReadCursor::new(&blob).read_utf8()?.strip_suffix(CERT_SUFFIX) else {
            return Err(invalid("a public key, not a certificate".to_owned()));
        };
        let (key, _, _) = HostKey::read_certificate(&blob, plain_type)?;
        let Some(certificate) = key.certificate().filter(|certificate| !certificate.is_host()) else {
            return Err(invalid("a host certificate, not a user certificate".to_owned()));
        };
        if key.public_key_blob() != self.public_key {
            return Err(invalid("the certificate is for another key".to_owned()));
        }
        let (valid_after, valid_before) = certificate.validity();
        self.certificate = Some(UserCertificate {
            key_id: certificate.key_id().to_owned(),
            principals: certificate.principals().to_vec(),
            valid_after,
            valid_before,
            blob,
        });
        Ok(self)
    }

    /// Issues a user certificate for `subject`'s public key with this key as the CA, and returns it in
    /// `-cert.pub` form, for [`Self::with_certificate`] on the subject or for `ssh -i`. An RSA CA signs with
    /// `rsa-sha2-512`. Servers trust it through `TrustedUserCAKeys` (OpenSSH) or `trusted_user_ca_keys`.
    pub fn sign_user_certificate(&self, subject: &UserKey, options: &UserCertificateOptions) -> CryptoResult<String> {
        if options.valid_after > options.valid_before {
            return Err(CryptoError::InvalidUserKey {
                reason: "a certificate that ends before it starts".to_owned(),
            });
        }
        let name = format!("{}{CERT_SUFFIX}", subject.key_type);
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|e| CryptoError::Random { reason: e.to_string() })?;

        let mut dst = WriteBuf::new();
        dst.write_utf8(&name)?;
        dst.write_string(&nonce)?;
        // The fields of the public key, after its type.
        dst.write_slice(&subject.public_key[4 + subject.key_type.len()..]);
        dst.write_u64(options.serial);
        dst.write_u32(SSH_CERT_TYPE_USER);
        dst.write_utf8(&options.key_id)?;
        let mut principals = WriteBuf::new();
        for principal in &options.principals {
            principals.write_utf8(principal)?;
        }
        dst.write_string(principals.as_slice())?;
        dst.write_u64(options.valid_after);
        dst.write_u64(options.valid_before);

        // Both lists are sorted by name, and the data of an option is itself a string.
        let mut critical_options = WriteBuf::new();
        for (option, value) in [
            ("force-command", &options.force_command),
            ("source-address", &options.source_address),
        ] {
            if let Some(value) = value {
                let mut data = WriteBuf::new();
                data.write_utf8(value)?;
                critical_options.write_utf8(option)?;
                critical_options.write_string(data.as_slice())?;
            }
        }
        dst.write_string(critical_options.as_slice())?;
        let mut extensions = WriteBuf::new();
        if options.permit_all {
            for extension in [
                "permit-X11-forwarding",
                "permit-agent-forwarding",
                "permit-port-forwarding",
                "permit-pty",
                "permit-user-rc",
            ] {
                extensions.write_utf8(extension)?;
                extensions.write_string(b"")?;
            }
        }
        dst.write_string(extensions.as_slice())?;
        dst.write_string(b"")?;
        dst.write_string(&self.public_key)?;
        let algorithm = if self.key_type == SSH_RSA {
            RSA_SHA2_512
        } else {
            self.key_type
        };
        let signature = self.sign(algorithm, dst.as_slice())?;
        dst.write_string(&signature)?;
        Ok(format!(
            "{name} {}",
            base64::engine::general_purpose::STANDARD.encode(dst.as_slice())
        ))
    }

    /// The attached certificate, if any.
    pub fn certificate(&self) -> Option<&UserCertificate> {
        self.certificate.as_ref()
    }

    /// The public key algorithm of the authentication request for the signature `algorithm`: the algorithm
    /// itself, or its `-cert-v01@openssh.com` form with a certificate.
    pub fn userauth_algorithm(&self, algorithm: &str) -> String {
        if self.certificate.is_some() {
            format!("{algorithm}-cert-v01@openssh.com")
        } else {
            algorithm.to_owned()
        }
    }

    /// The public key blob of the authentication request: the certificate when there is one.
    pub fn userauth_public_key(&self) -> &[u8] {
        self.certificate.as_ref().map_or(&self.public_key, |c| &c.blob)
    }

    /// The key type (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ...).
    pub fn key_type(&self) -> &'static str {
        self.key_type
    }

    /// The public key blob, as sent in the authentication request.
    pub fn public_key_blob(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key in `authorized_keys` form (`<type> <base64> <comment>`), without the comment when there is
    /// none, or one that would not stay on the line.
    pub fn authorized_key_line(&self) -> CryptoResult<String> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&self.public_key);
        let comment = self.key.comment.trim();
        if comment.is_empty() || comment.contains(char::is_control) {
            return Ok(format!("{} {encoded}", self.key_type));
        }
        Ok(format!("{} {encoded} {comment}", self.key_type))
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
            (SshBasePrivateKey::Ec(key), ECDSA_SHA2_NISTP521) if self.key_type == algorithm => {
                (SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_512), key)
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
            .field(
                "certificate_key_id",
                &self.certificate.as_ref().map(UserCertificate::key_id),
            )
            .finish_non_exhaustive()
    }
}

/// Checks the outer structure of an OpenSSH private key file (`PROTOCOL.key`) before picky reads it: picky
/// panics on the AES-128 ciphers, and allocates whatever length a damaged file gives. Tells whether the file is encrypted.
fn check_private_key_file(pem: &str) -> CryptoResult<bool> {
    let invalid = |reason: &str| CryptoError::InvalidUserKey {
        reason: reason.to_owned(),
    };
    let body = pem
        .split_once("-----BEGIN OPENSSH PRIVATE KEY-----")
        .and_then(|(_, rest)| rest.split_once("-----END"))
        .map(|(body, _)| body)
        .ok_or_else(|| invalid("not an OpenSSH private key file"))?;
    let encoded: String = body.split_ascii_whitespace().collect();
    let data = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| invalid(&e.to_string()))?;
    let data = data
        .strip_prefix(b"openssh-key-v1\0")
        .ok_or_else(|| invalid("not an OpenSSH private key"))?;
    let mut src = ReadCursor::new(data);
    let cipher = src.read_utf8()?;
    let kdf = src.read_utf8()?;
    let kdf_options = src.read_string()?;
    if !kdf_options.is_empty() {
        let mut options = ReadCursor::new(kdf_options);
        let _salt = options.read_string()?;
        let _rounds = options.read_u32()?;
    }
    let _count = src.read_u32()?;
    let _public_key = src.read_string()?;
    let private = src.read_string()?;
    match (cipher, kdf) {
        ("none", "none") => {}
        // Its fields can only be read once decrypted, which a wrong passphrase does not get past.
        ("aes256-ctr" | "aes256-cbc", "bcrypt") => return Ok(true),
        _ => {
            return Err(CryptoError::unsupported(format!(
                "a private key encrypted with `{cipher}` ({kdf})"
            )));
        }
    }
    let mut src = ReadCursor::new(private);
    let _check = (src.read_u32()?, src.read_u32()?);
    let fields = match src.read_utf8()? {
        SSH_ED25519 => 2,
        SSH_RSA => 6,
        ECDSA_SHA2_NISTP256 | ECDSA_SHA2_NISTP384 | ECDSA_SHA2_NISTP521 => 3,
        other => return Err(CryptoError::unsupported(format!("user key type {other}"))),
    };
    // Then the comment.
    for _ in 0..=fields {
        src.read_string()?;
    }
    Ok(false)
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
    use picky::ssh::certificate::SshCertType;

    use super::*;

    fn generated(kind: &str) -> UserKey {
        let key = match kind {
            "ed25519" => SshPrivateKey::generate_ed25519(None, Some("test".to_owned())).unwrap(),
            "rsa" => SshPrivateKey::generate_rsa(2048, None, Some("test".to_owned())).unwrap(),
            "p256" => SshPrivateKey::generate_ec(EcCurve::NistP256, None, Some("test".to_owned())).unwrap(),
            "p521" => SshPrivateKey::generate_ec(EcCurve::NistP521, None, Some("test".to_owned())).unwrap(),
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
            ("p521", &[ECDSA_SHA2_NISTP521][..]),
        ] {
            let key = generated(kind);
            let host_key = HostKey::parse(key.public_key_blob()).unwrap();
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
        for (kind, key_type) in [
            ("p256", ECDSA_SHA2_NISTP256),
            ("p384", ECDSA_SHA2_NISTP384),
            ("p521", ECDSA_SHA2_NISTP521),
        ] {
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
        let line = key.authorized_key_line().unwrap();
        // Round 11 bug: the comment was missing.
        assert!(line.starts_with("ssh-rsa AAAA") && line.ends_with(" test"), "{line}");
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

    fn certificate_line(key: &UserKey, cert_type: SshCertType) -> String {
        use picky::ssh::certificate::{SshCertKeyType, SshCertificateBuilder};
        let ca = SshPrivateKey::generate_ed25519(None, Some("ca".to_owned())).unwrap();
        let builder = SshCertificateBuilder::init();
        builder.cert_key_type(SshCertKeyType::SshEd25519V01);
        builder.key(key.key.public_key().clone());
        builder.cert_type(cert_type);
        builder.key_id("test-id".to_owned());
        builder.principals(vec!["alice".to_owned()]);
        builder.valid_after(0u64);
        builder.valid_before(u64::MAX);
        builder.signature_key(ca);
        builder.build().unwrap().to_string().unwrap()
    }

    #[test]
    fn user_certificate() {
        let key = generated("ed25519");
        assert_eq!(key.userauth_algorithm(SSH_ED25519), SSH_ED25519);
        assert_eq!(key.userauth_public_key(), key.public_key_blob());

        let line = certificate_line(&key, SshCertType::Client);
        let certified = key.clone().with_certificate(&line).unwrap();
        let certificate = certified.certificate().unwrap();
        assert_eq!(certificate.key_id(), "test-id");
        assert_eq!(certificate.principals(), ["alice"]);
        assert_eq!(certificate.validity(), (0, u64::MAX));
        assert_eq!(
            certified.userauth_algorithm(SSH_ED25519),
            "ssh-ed25519-cert-v01@openssh.com"
        );
        let blob = certified.userauth_public_key();
        assert_eq!(blob, certificate.blob());
        assert_eq!(
            ReadCursor::new(blob).read_utf8().unwrap(),
            "ssh-ed25519-cert-v01@openssh.com"
        );
        // The signature keeps the plain algorithm and still verifies with the key.
        let signature = certified.sign(SSH_ED25519, b"data").unwrap();
        HostKey::parse(key.public_key_blob())
            .unwrap()
            .verify(SSH_ED25519, b"data", &signature)
            .unwrap();
        assert!(format!("{certified:?}").contains("test-id"));

        // A certificate of another key, a host certificate and garbage are refused.
        let other = generated("ed25519");
        assert!(other.with_certificate(&line).is_err());
        let host = certificate_line(&key, SshCertType::Host);
        assert!(key.clone().with_certificate(&host).is_err());
        assert!(key.with_certificate("ssh-ed25519-cert-v01@openssh.com AAAA").is_err());
    }

    /// The file of a private key container with these fields.
    fn key_file(cipher: &str, kdf: &str, kdf_options: &[u8], private: &[u8]) -> String {
        let mut data = WriteBuf::new();
        data.write_slice(b"openssh-key-v1\0");
        data.write_utf8(cipher).unwrap();
        data.write_utf8(kdf).unwrap();
        data.write_string(kdf_options).unwrap();
        data.write_u32(1);
        data.write_string(b"").unwrap();
        data.write_string(private).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(data.as_slice());
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{encoded}\n-----END OPENSSH PRIVATE KEY-----\n")
    }

    /// Round 11 bug: a private key encrypted with AES-128 (`ssh-keygen -Z aes128-ctr`) made picky panic.
    #[test]
    fn private_keys_with_other_ciphers_are_refused() {
        let mut options = WriteBuf::new();
        options.write_string(&[7; 16]).unwrap();
        options.write_u32(1);
        for cipher in ["aes128-ctr", "aes128-cbc", "aes192-ctr", "aes256-gcm@openssh.com"] {
            let file = key_file(cipher, "bcrypt", options.as_slice(), &[0; 64]);
            let error = UserKey::from_openssh(&file, Some("secret")).unwrap_err();
            assert!(error.to_string().contains(cipher), "{error}");
        }
    }

    /// Round 11 bug: a damaged length in a key file was allocated as it is, up to 4 GiB.
    #[test]
    fn damaged_private_keys_are_errors() {
        let mut private = WriteBuf::new();
        private.write_slice(&[1, 2, 3, 4, 1, 2, 3, 4]);
        private.write_utf8(SSH_ED25519).unwrap();
        private.write_u32(u32::MAX);
        private.write_slice(&[0; 100]);
        let error = UserKey::from_openssh(&key_file("none", "none", b"", private.as_slice()), None).unwrap_err();
        // Our check's error, not picky's.
        assert!(matches!(error, CryptoError::Decode(_)), "{error:?}");
    }

    /// The value of an option was written as it is instead of as a string in the option's data: OpenSSH's server
    /// refused every certificate with a forced command or a source address. P-521 keys could not take part.
    #[test]
    fn issued_certificates_have_options_that_openssh_reads() {
        for (ca, subject) in [
            ("ed25519", "p521"),
            ("p521", "rsa"),
            ("rsa", "p256"),
            ("p384", "ed25519"),
        ] {
            let (ca, subject) = (generated(ca), generated(subject));
            let mut options = UserCertificateOptions::new("id", vec!["a".to_owned(), "b".to_owned()], 1000, 60);
            options.force_command = Some("ls".to_owned());
            options.source_address = Some("::1".to_owned());
            options.permit_all = false;
            let line = ca.sign_user_certificate(&subject, &options).unwrap();
            let blob = base64::engine::general_purpose::STANDARD
                .decode(line.split(' ').nth(1).unwrap())
                .unwrap();
            // Checks the signature.
            let key = HostKey::parse(&blob).unwrap();
            assert_eq!(key.public_key_blob(), subject.public_key_blob());
            let certificate = key.certificate().unwrap();
            assert_eq!(certificate.ca_key(), ca.public_key_blob());
            assert_eq!(
                certificate.critical_options(),
                [
                    ("force-command".to_owned(), b"\0\0\0\x02ls".to_vec()),
                    ("source-address".to_owned(), b"\0\0\0\x03::1".to_vec())
                ]
            );
            assert_eq!(
                subject
                    .with_certificate(&line)
                    .unwrap()
                    .certificate()
                    .unwrap()
                    .principals(),
                ["a", "b"]
            );
        }
    }

    /// Round 11 bug: a certificate with an extension or critical option OpenSSH does not define itself
    /// (`ssh-keygen -O extension:name@example.com`), or one newer than picky, could not be attached.
    #[test]
    fn certificates_with_other_options_attach() {
        let key = generated("ed25519");
        let mut options = WriteBuf::new();
        options.write_utf8("mine@example.com").unwrap();
        options.write_string(b"").unwrap();
        let mut blob = WriteBuf::new();
        blob.write_utf8("ssh-ed25519-cert-v01@openssh.com").unwrap();
        blob.write_string(&[9; 32]).unwrap();
        blob.write_slice(&key.public_key_blob()[4 + SSH_ED25519.len()..]);
        blob.write_u64(1);
        blob.write_u32(1);
        blob.write_utf8("id").unwrap();
        blob.write_string(b"").unwrap();
        blob.write_u64(0);
        blob.write_u64(u64::MAX);
        blob.write_string(options.as_slice()).unwrap();
        blob.write_string(options.as_slice()).unwrap();
        blob.write_string(b"").unwrap();
        blob.write_string(key.public_key_blob()).unwrap();
        // The server checks the signature.
        blob.write_string(b"").unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(blob.as_slice());
        let line = format!("ssh-ed25519-cert-v01@openssh.com {encoded} comment");
        let certified = key.with_certificate(&line).unwrap();
        assert_eq!(certified.certificate().unwrap().key_id(), "id");
        assert_eq!(certified.userauth_public_key(), blob.as_slice());
    }
}
