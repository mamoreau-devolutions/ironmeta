//! Server host keys and the signature of the exchange hash: `ssh-ed25519` ([RFC 8709]), `rsa-sha2-256` /
//! `rsa-sha2-512` ([RFC 8332]) and `ecdsa-sha2-nistp256` / `-nistp384` / `-nistp521` ([RFC 5656]).
//!
//! [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-3
//!
//! The key blobs are parsed here; the keys and the signature checks come from picky.
//!
//! [RFC 8709]: https://www.rfc-editor.org/rfc/rfc8709
//! [RFC 8332]: https://www.rfc-editor.org/rfc/rfc8332

use crypto_bigint::BoxedUint;
use ironssh_core::{ReadCursor, WriteBuf};
use picky::hash::HashAlgorithm;
use picky::key::PublicKey;
use picky::signature::{SignatureAlgorithm, SignatureError};

use crate::{CryptoError, CryptoResult, KexHash, PublicKeyFormat};

/// Ed25519 keys and signatures.
pub const SSH_ED25519: &str = "ssh-ed25519";
/// The RSA key type; also the SHA-1 signature algorithm, which is not accepted.
pub const SSH_RSA: &str = "ssh-rsa";
pub const RSA_SHA2_256: &str = "rsa-sha2-256";
pub const RSA_SHA2_512: &str = "rsa-sha2-512";
/// ECDSA keys and signatures; the key type is also the signature algorithm.
pub const ECDSA_SHA2_NISTP256: &str = "ecdsa-sha2-nistp256";
pub const ECDSA_SHA2_NISTP384: &str = "ecdsa-sha2-nistp384";
pub const ECDSA_SHA2_NISTP521: &str = "ecdsa-sha2-nistp521";

/// The host key algorithms this crate verifies, in order of preference (for `KEXINIT`).
pub const HOST_KEY_ALGORITHMS: &[&str] = &[
    SSH_ED25519,
    ECDSA_SHA2_NISTP256,
    ECDSA_SHA2_NISTP384,
    ECDSA_SHA2_NISTP521,
    RSA_SHA2_512,
    RSA_SHA2_256,
];

/// The curve identifier, curve OID and hash of an ECDSA key type.
fn ecdsa_parameters(
    key_type: &str,
) -> Option<(&'static str, &'static str, picky::oid::ObjectIdentifier, HashAlgorithm)> {
    match key_type {
        ECDSA_SHA2_NISTP256 => Some((
            ECDSA_SHA2_NISTP256,
            "nistp256",
            picky::oids::secp256r1(),
            HashAlgorithm::SHA2_256,
        )),
        ECDSA_SHA2_NISTP384 => Some((
            ECDSA_SHA2_NISTP384,
            "nistp384",
            picky::oids::secp384r1(),
            HashAlgorithm::SHA2_384,
        )),
        ECDSA_SHA2_NISTP521 => Some((
            ECDSA_SHA2_NISTP521,
            "nistp521",
            picky::oids::secp521r1(),
            HashAlgorithm::SHA2_512,
        )),
        _ => None,
    }
}

/// Smallest RSA modulus accepted, as OpenSSH does.
pub const MIN_RSA_BITS: usize = 1024;

const ED25519_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    Ed25519(PublicKey),
    Rsa {
        public_key: PublicKey,
        modulus_bits: usize,
    },
    Ecdsa {
        public_key: PublicKey,
        key_type: &'static str,
        hash: HashAlgorithm,
    },
}

/// The suffix of the OpenSSH certificate key types and algorithms (`PROTOCOL.certkeys`).
pub const CERT_SUFFIX: &str = "-cert-v01@openssh.com";

/// The host certificate algorithms this crate verifies, in order of preference. They are offered only when
/// the client can check a certificate (a `known_hosts` `@cert-authority` line for the host).
pub const HOST_CERT_ALGORITHMS: &[&str] = &[
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
];

pub(crate) const SSH_CERT_TYPE_USER: u32 = 1;
const SSH_CERT_TYPE_HOST: u32 = 2;

/// An OpenSSH certificate: a host key, or a user key presented for `publickey`. Its CA signature is checked
/// when it is parsed; whether the CA is trusted, and the principals, validity and critical options, are for
/// the caller (see the connector's `known_hosts` and `check_user_certificate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCertificate {
    ca_key: Vec<u8>,
    is_host: bool,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    critical_options: Vec<(String, Vec<u8>)>,
    extensions: Vec<String>,
}

impl HostCertificate {
    /// The blob of the CA key that signed the certificate.
    pub fn ca_key(&self) -> &[u8] {
        &self.ca_key
    }

    /// Whether it is a host certificate (not a user certificate).
    pub fn is_host(&self) -> bool {
        self.is_host
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The host names the certificate is valid for.
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Validity, in seconds since the Unix epoch.
    pub(crate) fn validity(&self) -> (u64, u64) {
        (self.valid_after, self.valid_before)
    }

    /// Whether `now` (seconds since the Unix epoch) is within the validity period.
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.valid_after <= now && now < self.valid_before
    }

    /// The critical options of a user certificate (`force-command`, `source-address`, ...), each with its
    /// data (a `string` for both of those). A server must refuse a certificate with one it cannot honour.
    /// Host certificates have none (one voids the certificate when it is parsed).
    pub fn critical_options(&self) -> &[(String, Vec<u8>)] {
        &self.critical_options
    }

    /// The extension names of a user certificate (`permit-pty`, `permit-port-forwarding`, ...).
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }
}

/// The names of a certificate's critical options or extensions, with their data (`string name`,
/// `string data` pairs, each name once; ssh-keygen sorts them, other tools may not).
fn read_options(data: &[u8]) -> CryptoResult<Vec<(String, Vec<u8>)>> {
    let mut src = ReadCursor::new(data);
    let mut options: Vec<(String, Vec<u8>)> = Vec::new();
    while !src.is_empty() {
        let name = src.read_utf8()?.to_owned();
        if options.iter().any(|(seen, _)| *seen == name) {
            return Err(CryptoError::invalid_host_key("certificate option repeated"));
        }
        options.push((name, src.read_string()?.to_vec()));
    }
    Ok(options)
}

/// A server host key (`K_S`), parsed from its blob: a plain key or an OpenSSH host certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    blob: Vec<u8>,
    /// The plain public key blob: `blob` itself, or the key a certificate certifies.
    public_key: Vec<u8>,
    key: Key,
    certificate: Option<HostCertificate>,
}

impl HostKey {
    /// Parses a public key blob (`string key type` followed by the key fields), or an OpenSSH certificate,
    /// whose CA signature is checked.
    pub fn parse(blob: &[u8]) -> CryptoResult<Self> {
        let mut src = ReadCursor::new(blob);
        let key_type = src.read_utf8()?;
        if let Some(plain_type) = key_type.strip_suffix(CERT_SUFFIX) {
            return Self::parse_certificate(blob, plain_type);
        }
        let key = parse_key(key_type, &mut src)?;
        if !src.is_empty() {
            return Err(CryptoError::invalid_host_key("trailing bytes after the key"));
        }
        Ok(Self {
            blob: blob.to_vec(),
            public_key: blob.to_vec(),
            key,
            certificate: None,
        })
    }

    fn parse_certificate(blob: &[u8], plain_type: &str) -> CryptoResult<Self> {
        let (key, signed_len, signature) = Self::read_certificate(blob, plain_type)?;
        let ca = key.certificate().map(HostCertificate::ca_key).unwrap_or_default();
        // Before parsing it: a packet holds enough nested certificates to overflow the stack.
        if ReadCursor::new(ca).read_utf8()?.ends_with(CERT_SUFFIX) {
            return Err(CryptoError::invalid_host_key("a certificate signed by a certificate"));
        }
        let ca = Self::parse(ca)?;
        let signature_algorithm = ReadCursor::new(signature).read_utf8()?;
        ca.verify(signature_algorithm, &blob[..signed_len], signature)?;
        Ok(key)
    }

    /// The certificate `blob` without checking its signature: also returns the length of what is signed, and
    /// the signature.
    pub(crate) fn read_certificate<'a>(blob: &'a [u8], plain_type: &str) -> CryptoResult<(Self, usize, &'a [u8])> {
        let mut src = ReadCursor::new(blob);
        src.read_utf8()?;
        let _nonce = src.read_string()?;
        let fields_start = src.pos();
        let key = parse_key(plain_type, &mut src)?;
        let mut public_key = WriteBuf::new();
        public_key.write_utf8(plain_type)?;
        public_key.write_slice(&blob[fields_start..src.pos()]);
        let _serial = src.read_u64()?;
        let cert_type = src.read_u32()?;
        // Anything else would otherwise pass for a user certificate.
        if !matches!(cert_type, SSH_CERT_TYPE_USER | SSH_CERT_TYPE_HOST) {
            return Err(CryptoError::invalid_host_key("unknown certificate type"));
        }
        let key_id = src.read_utf8()?.to_owned();
        let mut principals = Vec::new();
        let mut list = ReadCursor::new(src.read_string()?);
        while !list.is_empty() {
            principals.push(list.read_utf8()?.to_owned());
        }
        let valid_after = src.read_u64()?;
        let valid_before = src.read_u64()?;
        let critical_options = read_options(src.read_string()?)?;
        // No critical option is defined for host certificates: one the client cannot honour voids it.
        if cert_type == SSH_CERT_TYPE_HOST && !critical_options.is_empty() {
            return Err(CryptoError::invalid_host_key("host certificate with critical options"));
        }
        let extensions = read_options(src.read_string()?)?
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let _reserved = src.read_string()?;
        let ca_key = src.read_string()?;
        let signed_len = src.pos();
        let signature = src.read_string()?;
        if !src.is_empty() {
            return Err(CryptoError::invalid_host_key("trailing bytes after the certificate"));
        }
        let key = Self {
            blob: blob.to_vec(),
            public_key: public_key.into_inner(),
            key,
            certificate: Some(HostCertificate {
                ca_key: ca_key.to_vec(),
                is_host: cert_type == SSH_CERT_TYPE_HOST,
                key_id,
                principals,
                valid_after,
                valid_before,
                critical_options,
                extensions,
            }),
        };
        Ok((key, signed_len, signature))
    }

    /// The certificate, when the host key is one.
    pub fn certificate(&self) -> Option<&HostCertificate> {
        self.certificate.as_ref()
    }

    /// The plain public key blob: the blob itself, or the key a certificate certifies.
    pub fn public_key_blob(&self) -> &[u8] {
        &self.public_key
    }
}

/// Reads the fields of a plain key of type `key_type`.
fn parse_key(key_type: &str, src: &mut ReadCursor<'_>) -> CryptoResult<Key> {
    let key = {
        match key_type {
            SSH_ED25519 => {
                let key = src.read_string()?;
                if key.len() != ED25519_KEY_LEN {
                    return Err(CryptoError::invalid_host_key(format!(
                        "Ed25519 key of {} bytes",
                        key.len()
                    )));
                }
                Key::Ed25519(PublicKey::from_ed_encoded_components(&picky::oids::ed25519(), key))
            }
            SSH_RSA => {
                let e = src.read_mpint()?;
                let n = src.read_mpint()?;
                let (Some(e), Some(n)) = (e.unsigned_be(), n.unsigned_be()) else {
                    return Err(CryptoError::invalid_host_key("negative RSA component"));
                };
                let modulus_bits = n.first().map_or(0, |&b| {
                    (n.len() - 1) * 8 + usize::try_from(u8::BITS - b.leading_zeros()).unwrap_or(8)
                });
                if modulus_bits < MIN_RSA_BITS {
                    return Err(CryptoError::invalid_host_key(format!(
                        "{modulus_bits}-bit RSA modulus, at least {MIN_RSA_BITS} required"
                    )));
                }
                let public_key = PublicKey::from_rsa_components(
                    &BoxedUint::from_be_slice_vartime(n),
                    &BoxedUint::from_be_slice_vartime(e),
                );
                Key::Rsa {
                    public_key,
                    modulus_bits,
                }
            }
            other => {
                let Some((key_type, curve_name, curve_oid, hash)) = ecdsa_parameters(other) else {
                    return Err(CryptoError::unsupported(format!("host key type `{other}`")));
                };
                let identifier = src.read_utf8()?;
                if identifier != curve_name {
                    return Err(CryptoError::invalid_host_key(format!(
                        "curve `{identifier}` in a `{key_type}` key"
                    )));
                }
                let point = src.read_string()?;
                // An uncompressed SEC1 point (RFC 5656 section 3.1).
                if point.first() != Some(&0x04) {
                    return Err(CryptoError::invalid_host_key("ECDSA point is not uncompressed"));
                }
                Key::Ecdsa {
                    public_key: PublicKey::from_ec_encoded_components(&curve_oid, point),
                    key_type,
                    hash,
                }
            }
        }
    };
    Ok(key)
}

impl HostKey {
    /// The type of the (certified) key, such as `ssh-ed25519` or `ssh-rsa`.
    pub fn key_type(&self) -> &'static str {
        match self.key {
            Key::Ed25519(_) => SSH_ED25519,
            Key::Rsa { .. } => SSH_RSA,
            Key::Ecdsa { key_type, .. } => key_type,
        }
    }

    /// The key blob, as received.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// SHA-256 of the plain key blob (for a certificate, of the key it certifies): the fingerprint OpenSSH
    /// shows (in base64) and known hosts checks can compare.
    pub fn fingerprint_sha256(&self) -> Vec<u8> {
        KexHash::Sha256.digest(&self.public_key)
    }

    /// The fingerprint as OpenSSH writes it: `SHA256:` and base64.
    pub fn fingerprint(&self) -> String {
        use base64::Engine as _;
        let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(self.fingerprint_sha256());
        format!("SHA256:{digest}")
    }

    /// The fingerprint with SHA-1, as some old tools show it: `SHA1:` and base64. SHA-1 is broken: do not decide on it alone.
    pub fn fingerprint_sha1(&self) -> String {
        use base64::Engine as _;
        let digest = HashAlgorithm::SHA1.digest(&self.public_key);
        let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
        format!("SHA1:{digest}")
    }

    /// The old form of the fingerprint, `MD5:` and hexadecimal. MD5 is broken: do not decide on it alone.
    pub fn fingerprint_md5(&self) -> String {
        let digest = HashAlgorithm::MD5.digest(&self.public_key);
        let digits: Vec<String> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("MD5:{}", digits.join(":"))
    }

    /// The plain key as a file, with `comment` where the format has a place for it.
    pub fn to_public_file(&self, format: PublicKeyFormat, comment: &str) -> CryptoResult<String> {
        crate::key_file::public_file(&self.public_key, self.key_type(), format, comment)
    }

    /// The RSA modulus size in bits, for an RSA key.
    pub fn rsa_bits(&self) -> Option<usize> {
        match self.key {
            Key::Rsa { modulus_bits, .. } => Some(modulus_bits),
            Key::Ed25519(_) | Key::Ecdsa { .. } => None,
        }
    }

    /// Checks a signature blob (`string algorithm`, `string signature`) over `data`.
    ///
    /// `algorithm` is the negotiated host key algorithm: the blob must use it, and it must suit the key.
    ///
    /// For a certificate the negotiated algorithm is the certificate one (`ssh-ed25519-cert-v01@openssh.com`)
    /// and the signature uses the plain one (`ssh-ed25519`), made with the certified key.
    pub fn verify(&self, algorithm: &str, data: &[u8], signature_blob: &[u8]) -> CryptoResult<()> {
        let algorithm = match (&self.certificate, algorithm.strip_suffix(CERT_SUFFIX)) {
            (Some(_), Some(plain)) => plain,
            (None, None) => algorithm,
            _ => {
                return Err(CryptoError::unsupported(format!(
                    "host key algorithm `{algorithm}` with this {} host key",
                    if self.certificate.is_some() {
                        "certificate"
                    } else {
                        "plain"
                    }
                )));
            }
        };
        let mut src = ReadCursor::new(signature_blob);
        let blob_algorithm = src.read_utf8()?;
        let signature = src.read_string()?;
        if !src.is_empty() {
            return Err(CryptoError::invalid_signature("trailing bytes after the signature"));
        }
        if blob_algorithm != algorithm {
            return Err(CryptoError::invalid_signature(format!(
                "signed with `{blob_algorithm}`, but `{algorithm}` was negotiated"
            )));
        }
        if let Key::Ecdsa {
            public_key,
            key_type,
            hash,
        } = &self.key
        {
            if algorithm != *key_type {
                return Err(CryptoError::unsupported(format!(
                    "signature algorithm `{algorithm}` with a `{key_type}` key"
                )));
            }
            let der = ecdsa_ssh_to_der(signature)?;
            return SignatureAlgorithm::Ecdsa(*hash)
                .verify(public_key, data, &der)
                .map_err(|e| match e {
                    SignatureError::BadSignature => CryptoError::BadSignature,
                    other => CryptoError::invalid_signature(other.to_string()),
                });
        }
        let (scheme, public_key) = match (&self.key, algorithm) {
            (Key::Ed25519(public_key), SSH_ED25519) => {
                if signature.len() != ED25519_SIGNATURE_LEN {
                    return Err(CryptoError::invalid_signature(format!(
                        "Ed25519 signature of {} bytes",
                        signature.len()
                    )));
                }
                (SignatureAlgorithm::Ed25519, public_key)
            }
            (Key::Rsa { public_key, .. }, RSA_SHA2_256) => {
                (SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_256), public_key)
            }
            (Key::Rsa { public_key, .. }, RSA_SHA2_512) => {
                (SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA2_512), public_key)
            }
            _ => {
                return Err(CryptoError::unsupported(format!(
                    "signature algorithm `{algorithm}` with a `{}` key",
                    self.key_type()
                )));
            }
        };
        // Some signers drop the leading zero bytes of an RSA signature; OpenSSH puts them back.
        let mut padded = Vec::new();
        let signature = match self.rsa_bits().map(|bits| bits.div_ceil(8)) {
            Some(len) if signature.len() < len => {
                padded.resize(len - signature.len(), 0);
                padded.extend_from_slice(signature);
                padded.as_slice()
            }
            _ => signature,
        };
        scheme.verify(public_key, data, signature).map_err(|e| match e {
            SignatureError::BadSignature => CryptoError::BadSignature,
            other => CryptoError::invalid_signature(other.to_string()),
        })
    }
}

/// Converts an SSH ECDSA signature (`mpint r`, `mpint s`) to the DER `SEQUENCE { INTEGER r, INTEGER s }`
/// picky takes.
fn ecdsa_ssh_to_der(signature: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut src = ReadCursor::new(signature);
    let r = src.read_mpint()?;
    let s = src.read_mpint()?;
    if !src.is_empty() {
        return Err(CryptoError::invalid_signature(
            "trailing bytes after the ECDSA signature",
        ));
    }
    let (Some(r), Some(s)) = (r.unsigned_be(), s.unsigned_be()) else {
        return Err(CryptoError::invalid_signature("negative ECDSA signature component"));
    };
    let mut body = Vec::new();
    for value in [r, s] {
        let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
        let value = &value[start..];
        let pad = value.first().is_none_or(|&b| b & 0x80 != 0);
        body.push(0x02);
        der_length(&mut body, value.len() + usize::from(pad));
        if pad {
            body.push(0);
        }
        body.extend_from_slice(value);
    }
    let mut der = vec![0x30];
    der_length(&mut der, body.len());
    der.extend_from_slice(&body);
    Ok(der)
}

fn der_length(dst: &mut Vec<u8>, len: usize) {
    // Signature components are at most 66 bytes: two length bytes at most.
    if len < 0x80 {
        dst.push(len as u8);
    } else if len < 0x100 {
        dst.extend_from_slice(&[0x81, len as u8]);
    } else {
        dst.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

/// Encodes an Ed25519 public key blob.
pub fn encode_ed25519_public_key(public_key: &[u8; 32]) -> Vec<u8> {
    let mut dst = WriteBuf::with_capacity(4 + SSH_ED25519.len() + 4 + 32);
    // Both strings are short: the writes cannot fail.
    let _ = dst.write_utf8(SSH_ED25519);
    let _ = dst.write_string(public_key);
    dst.into_inner()
}

/// Encodes a signature blob: `string algorithm`, `string signature`.
pub fn encode_signature(algorithm: &str, signature: &[u8]) -> CryptoResult<Vec<u8>> {
    let mut dst = WriteBuf::with_capacity(8 + algorithm.len() + signature.len());
    dst.write_utf8(algorithm)?;
    dst.write_string(signature)?;
    Ok(dst.into_inner())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::test_util::hex;

    // RFC 8032 section 7.1, test 1.
    const SECRET: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const SIGNATURE_EMPTY: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&hex(SECRET).try_into().unwrap())
    }

    fn host_key() -> HostKey {
        HostKey::parse(&encode_ed25519_public_key(&hex(PUBLIC).try_into().unwrap())).unwrap()
    }

    #[test]
    fn ed25519_known_signature() {
        assert_eq!(signing_key().verifying_key().as_bytes().as_slice(), hex(PUBLIC));
        let key = host_key();
        assert_eq!(key.key_type(), SSH_ED25519);
        let blob = encode_signature(SSH_ED25519, &hex(SIGNATURE_EMPTY)).unwrap();
        key.verify(SSH_ED25519, b"", &blob).unwrap();
        assert_eq!(key.verify(SSH_ED25519, b"x", &blob), Err(CryptoError::BadSignature));
    }

    #[test]
    fn ed25519_sign_and_verify() {
        let key = host_key();
        let data = b"exchange hash";
        let blob = encode_signature(SSH_ED25519, &signing_key().sign(data).to_bytes()).unwrap();
        key.verify(SSH_ED25519, data, &blob).unwrap();

        // Wrong negotiated algorithm, wrong blob algorithm, truncated signature.
        assert!(matches!(
            key.verify(RSA_SHA2_256, data, &blob),
            Err(CryptoError::InvalidSignature { .. })
        ));
        let mismatched = encode_signature(RSA_SHA2_256, &signing_key().sign(data).to_bytes()).unwrap();
        assert!(matches!(
            key.verify(RSA_SHA2_256, data, &mismatched),
            Err(CryptoError::Unsupported { .. })
        ));
        let short = encode_signature(SSH_ED25519, &[0; 63]).unwrap();
        assert!(matches!(
            key.verify(SSH_ED25519, data, &short),
            Err(CryptoError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn parse_errors() {
        let mut blob = encode_ed25519_public_key(&[1; 32]);
        blob.push(0);
        assert!(HostKey::parse(&blob).is_err());
        assert!(HostKey::parse(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x01\x00").is_err());
        assert!(matches!(
            HostKey::parse(b"\x00\x00\x00\x07ssh-dss"),
            Err(CryptoError::Unsupported { .. })
        ));
    }

    /// Certificates inside certificates, as many as a packet holds: refused at the first, not after a recursion that
    /// ends the process.
    #[test]
    fn nested_certificates() {
        let public_key = hex(PUBLIC);
        let mut blob = encode_ed25519_public_key(&public_key.clone().try_into().unwrap());
        while blob.len() < 250_000 {
            let mut dst = WriteBuf::new();
            dst.write_utf8("ssh-ed25519-cert-v01@openssh.com").unwrap();
            dst.write_string(&[]).unwrap();
            dst.write_string(&public_key).unwrap();
            dst.write_u64(0);
            dst.write_u32(SSH_CERT_TYPE_HOST);
            for _ in 0..2 {
                dst.write_string(&[]).unwrap(); // the key id and the principals
            }
            dst.write_u64(0);
            dst.write_u64(u64::MAX);
            for _ in 0..3 {
                dst.write_string(&[]).unwrap(); // the options, the extensions and the reserved field
            }
            dst.write_string(&blob).unwrap();
            dst.write_string(&[]).unwrap();
            blob = dst.into_inner();
        }
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(move || {
                let error = HostKey::parse(&blob).unwrap_err();
                assert_eq!(
                    error,
                    CryptoError::invalid_host_key("a certificate signed by a certificate")
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn rsa_blob(e: &[u8], n: &[u8]) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_utf8(SSH_RSA).unwrap();
        dst.write_mpint(&ironssh_core::Mpint::from_unsigned_be(e)).unwrap();
        dst.write_mpint(&ironssh_core::Mpint::from_unsigned_be(n)).unwrap();
        dst.into_inner()
    }

    #[test]
    fn rsa_parsing() {
        let mut n = vec![0xc5; 256];
        n[255] |= 1;
        let key = HostKey::parse(&rsa_blob(&[1, 0, 1], &n)).unwrap();
        assert_eq!(key.key_type(), SSH_RSA);
        assert_eq!(key.rsa_bits(), Some(2048));
        assert!(matches!(
            HostKey::parse(&rsa_blob(&[1, 0, 1], &[0xc5; 64])),
            Err(CryptoError::InvalidHostKey { .. })
        ));
        // SHA-1 signatures are refused.
        let blob = encode_signature(SSH_RSA, &[0; 256]).unwrap();
        assert!(matches!(
            key.verify(SSH_RSA, b"", &blob),
            Err(CryptoError::Unsupported { .. })
        ));
    }

    /// A 2048-bit RSA key and signatures of `RSA_MESSAGE`, generated with OpenSSL.
    const RSA_N: &str = concat!(
        "ebfc2a47118cd68997d3d1114bae327737cd0c14983a0aa49ecb24bacc569a332dc1e13704a1e3ffa0729e19f91f9170",
        "072f3ff38b838ce403b9eb1c9ef84dc9ea9fe949fce1cd8734d9a1e3ec7288e79b3b41a62db1f2ebcf3a2414cebb6af7",
        "3a2ff6bfdca20c14361542205d69d65d5bdf995dd64df3eac2b2e82faffe79a178d1cd1802bd4e5447df5d37cef9f8f9",
        "7adb78f6636cd0d02917919d659e2263eefc48329338c05a91cf749d168e1eb735e5c5cffb31189902e67c78a564e3eb",
        "93dbe422f6de3b3bf6207ac8f192a0d80ad6bce9f5d5f1cffe47569f4c4bcf86bd65af4d4fc143a72b00db40e343f76c",
        "a44421e87ea725cdcfab728a0cfda32d",
    );
    const RSA_MESSAGE: &[u8] = b"ironssh exchange hash";
    const RSA_SHA256_SIGNATURE: &str = concat!(
        "03c7de86629e7d767fb226d09555b6920c65ff87904963922885d9aaffdb708f48b08f620516023e90e6794b881c2ff0",
        "66fa918fc33a41ba7f5d685b30b1f464c166d64296aee2947f72fdae1dd71ed6dbf91e13f01f8bc7857fbaf85ea11015",
        "c572327bffb8b76fb52723df3a7dfcdc20a3d77f1ab5b5e642d39b406ae0ff23cec924816c75dd9f4c21279ff0efa6b0",
        "65840ab2bdf08303157809151f098565553600ed644672c9fdfc21e42d5e5161993933ac260ca3ec2630111f9f3572a5",
        "31932b521e4b7ce1fc656420a763be2b8e6cab1f46514b12bd496957f6039886a397357cfb5c4790940cfe55555f3b98",
        "09421ac8a5627010de1cbd8346252174",
    );
    const RSA_SHA512_SIGNATURE: &str = concat!(
        "159c058e66057f056c0b06761b099232fb197f8e66f7feaabced6500c44185dabdf26694c0434fc6e0f1f1960cd55fa9",
        "18bada9b854fcfb3619168513ead8cf185fce18fe35384cd8968768d3e701cb0d82fd63f1cf24f652dbdf9dfb3070a23",
        "16cf7580dd275ac24749a67c1048749c8104fad7bfbf3020a65b76a8cce0bff0b40a6d313d5c29a62b6f5b7328137975",
        "c116f3959f4a0eaa97ef6bc53549bb682eadaabb62306f4d5b52acd332f3a350c0470cbd9ba16d0ac0b42af48dc43219",
        "5a455f6e925bbf3ff5dbd3afb4e1facfde43f55c7570fe9e0042f583d1d2cb3d3e3720103d7ff0d9b20e115b5d2b0f0a",
        "64a8a600424ff40e13c2cd6148885001",
    );

    #[test]
    fn rsa_known_signatures() {
        let key = HostKey::parse(&rsa_blob(&[1, 0, 1], &hex(RSA_N))).unwrap();
        assert_eq!(key.rsa_bits(), Some(2048));
        for (algorithm, signature) in [
            (RSA_SHA2_256, RSA_SHA256_SIGNATURE),
            (RSA_SHA2_512, RSA_SHA512_SIGNATURE),
        ] {
            let blob = encode_signature(algorithm, &hex(signature)).unwrap();
            key.verify(algorithm, RSA_MESSAGE, &blob).unwrap();
            assert_eq!(key.verify(algorithm, b"other", &blob), Err(CryptoError::BadSignature));
        }
        // A SHA-256 signature presented as SHA-512 does not verify.
        let blob = encode_signature(RSA_SHA2_512, &hex(RSA_SHA256_SIGNATURE)).unwrap();
        assert_eq!(
            key.verify(RSA_SHA2_512, RSA_MESSAGE, &blob),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn fingerprint() {
        let key = host_key();
        assert_eq!(key.fingerprint_sha256(), KexHash::Sha256.digest(key.blob()));
        assert_eq!(key.fingerprint_sha1().len(), 5 + 27);
        assert_eq!(key.fingerprint_md5().split(':').count(), 17);
    }

    #[test]
    fn public_files() {
        let key = HostKey::parse(&encode_ed25519_public_key(&[7; 32])).unwrap();
        let encoded = "AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
        let file = |format, comment: &str| key.to_public_file(format, comment).unwrap();
        assert_eq!(
            file(PublicKeyFormat::OpenSsh, "a\nb"),
            format!("ssh-ed25519 {encoded}BwcH a b\n")
        );
        assert_eq!(
            file(PublicKeyFormat::Rfc4716, &"é".repeat(40)),
            format!(
                "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"{}\\\n{}\"\n{encoded}\nBwcH\n---- END SSH2 PUBLIC KEY ----\n",
                "é".repeat(30),
                "é".repeat(10)
            )
        );
        assert_eq!(
            file(PublicKeyFormat::Pem, "x"),
            "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEABwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n-----END PUBLIC KEY-----\n"
        );
    }

    #[test]
    fn host_certificate() {
        use base64::Engine as _;
        use picky::ssh::SshPrivateKey;
        use picky::ssh::certificate::{SshCertKeyType, SshCertType, SshCertificateBuilder};

        let host = SshPrivateKey::generate_ed25519(None, None).unwrap();
        let build = |cert_type: SshCertType, principals: Vec<String>| {
            let builder = SshCertificateBuilder::init();
            builder.cert_key_type(SshCertKeyType::SshEd25519V01);
            builder.key(host.public_key().clone());
            builder.cert_type(cert_type);
            builder.key_id("host-id".to_owned());
            builder.principals(principals);
            builder.valid_after(100u64);
            builder.valid_before(200u64);
            builder.signature_key(SshPrivateKey::generate_ed25519(None, None).unwrap());
            let line = builder.build().unwrap().to_string().unwrap();
            base64::engine::general_purpose::STANDARD
                .decode(line.split_whitespace().nth(1).unwrap())
                .unwrap()
        };
        let blob = build(SshCertType::Host, vec!["server.example".to_owned()]);
        let key = HostKey::parse(&blob).unwrap();
        let certificate = key.certificate().unwrap();
        assert!(certificate.is_host());
        assert_eq!(certificate.key_id(), "host-id");
        assert_eq!(certificate.principals(), ["server.example"]);
        assert!(certificate.is_valid_at(150) && !certificate.is_valid_at(99) && !certificate.is_valid_at(200));
        assert_eq!(key.key_type(), SSH_ED25519);
        assert_eq!(key.blob(), blob);
        assert_eq!(ReadCursor::new(key.public_key_blob()).read_utf8().unwrap(), SSH_ED25519);
        assert_eq!(key.fingerprint_sha256(), KexHash::Sha256.digest(key.public_key_blob()));

        // The exchange hash is signed with the certified key, under the plain algorithm name.
        let user_key = crate::UserKey::from_picky(host.clone()).unwrap();
        let signature = user_key.sign(SSH_ED25519, b"hash").unwrap();
        key.verify("ssh-ed25519-cert-v01@openssh.com", b"hash", &signature)
            .unwrap();
        assert!(key.verify(SSH_ED25519, b"hash", &signature).is_err());
        let plain = HostKey::parse(key.public_key_blob()).unwrap();
        assert!(
            plain
                .verify("ssh-ed25519-cert-v01@openssh.com", b"hash", &signature)
                .is_err()
        );

        // A user certificate parses (the caller refuses it); a tampered one fails the CA signature.
        assert!(
            !HostKey::parse(&build(SshCertType::Client, Vec::new()))
                .unwrap()
                .certificate()
                .unwrap()
                .is_host()
        );
        let mut tampered = blob;
        let at = tampered.windows(14).position(|w| w == b"server.example").unwrap();
        tampered[at] = b'S';
        assert!(HostKey::parse(&tampered).is_err());
    }

    /// Round 6 bug: an RSA signature whose leading zero byte the signer dropped (one in 256) was refused.
    #[test]
    fn a_short_rsa_signature() {
        // A throwaway 1024-bit key and its signature of `message 35`, made with OpenSSL.
        let n = concat!(
            "ba05a92331b5297f4bfde9c680f97e7920250fcca65843f529bfcc2fd6adb53a9f1b65b27f2d7d44f40a56d24d141d91",
            "1f11302d4fc7bec91e8cbc95502efc602a09111ac7dcd64b4e27d10140fa733cd928408266d5f11fab9ee2c61522d32d",
            "a197d9a9deefa30b2843e19637dbb7f98f8632c970692fe488ece002ada8e961",
        );
        let signature = hex(concat!(
            "00b0bb0082cc51a0d0806cba12d753e74e4afba45c6a13f34ad3d79d4c895d9babcee41acff988de63e27ecdc9846f95",
            "ff8fdc109144da6e942a10509c61edd279af6b44f2638f8d399e4d8164b54ac00b63d674c1dbdaae2b138206801267c6",
            "96f42bc53c3a07d3a79dbb9ec76bdd0a4144d5470dbab87ce848a87901766988",
        ));
        let key = HostKey::parse(&rsa_blob(&[1, 0, 1], &hex(n))).unwrap();
        assert_eq!((signature.len(), signature[0]), (128, 0));
        for signature in [&signature[..], &signature[1..]] {
            let blob = encode_signature(RSA_SHA2_256, signature).unwrap();
            key.verify(RSA_SHA2_256, b"message 35", &blob).unwrap();
            assert_eq!(
                key.verify(RSA_SHA2_256, b"message 36", &blob),
                Err(CryptoError::BadSignature)
            );
        }
    }
}
