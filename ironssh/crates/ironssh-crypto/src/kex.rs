//! Key exchange: the shared secret `K`, the exchange hash `H` ([RFC 4253] section 8), the
//! `curve25519-sha256` method ([RFC 8731]), the `ecdh-sha2-nistp256` / `-nistp384` / `-nistp521` methods
//! ([RFC 5656] section 4) and, through `EcdhExchange`, the post-quantum hybrids.
//!
//! [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-4
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-8
//! [RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731

use core::fmt;

use ironssh_core::WriteBuf;
use ironssh_pdu::{KexEcdhInit, KexEcdhReply};
use picky::hash::HashAlgorithm;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{CryptoError, CryptoResult, HostKey};

/// `curve25519-sha256` ([RFC 8731]).
///
/// [RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731
pub const CURVE25519_SHA256: &str = "curve25519-sha256";
/// `curve25519-sha256@libssh.org`, the name used before RFC 8731; identical to [`CURVE25519_SHA256`].
pub const CURVE25519_SHA256_LIBSSH: &str = "curve25519-sha256@libssh.org";
pub const ECDH_SHA2_NISTP256: &str = "ecdh-sha2-nistp256";
pub const ECDH_SHA2_NISTP384: &str = "ecdh-sha2-nistp384";
pub const ECDH_SHA2_NISTP521: &str = "ecdh-sha2-nistp521";
pub const DH_GROUP14_SHA256: &str = "diffie-hellman-group14-sha256";
pub const DH_GROUP16_SHA512: &str = "diffie-hellman-group16-sha512";
pub const DH_GROUP18_SHA512: &str = "diffie-hellman-group18-sha512";
/// `mlkem768x25519-sha256`: ML-KEM-768 and X25519 combined (RFC 10042, OpenSSH 9.9).
pub const MLKEM768X25519_SHA256: &str = "mlkem768x25519-sha256";
/// `mlkem768nistp256-sha256`: ML-KEM-768 and P-256 combined (RFC 10042).
pub const MLKEM768NISTP256_SHA256: &str = "mlkem768nistp256-sha256";
/// `mlkem1024nistp384-sha384`: ML-KEM-1024 and P-384 combined (RFC 10042).
pub const MLKEM1024NISTP384_SHA384: &str = "mlkem1024nistp384-sha384";
/// `sntrup761x25519-sha512`: Streamlined NTRU Prime 761 and X25519 combined (OpenSSH 9.9).
pub const SNTRUP761X25519_SHA512: &str = "sntrup761x25519-sha512";
/// `sntrup761x25519-sha512@openssh.com`, the name used before it was registered (OpenSSH 8.5); identical to
/// [`SNTRUP761X25519_SHA512`].
pub const SNTRUP761X25519_SHA512_OPENSSH: &str = "sntrup761x25519-sha512@openssh.com";

/// The hash function of a key exchange method, used for the exchange hash and the key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KexHash {
    Sha256,
    Sha384,
    Sha512,
}

impl KexHash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.picky().digest(data)
    }

    /// Size of the digest in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn picky(self) -> HashAlgorithm {
        match self {
            Self::Sha256 => HashAlgorithm::SHA2_256,
            Self::Sha384 => HashAlgorithm::SHA2_384,
            Self::Sha512 => HashAlgorithm::SHA2_512,
        }
    }
}

/// A key exchange method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KexMethod {
    /// `curve25519-sha256` or `curve25519-sha256@libssh.org`.
    Curve25519Sha256,
    EcdhSha2NistP256,
    EcdhSha2NistP384,
    EcdhSha2NistP521,
    DhGroup14Sha256,
    DhGroup16Sha512,
    DhGroup18Sha512,
    /// `mlkem768x25519-sha256`, post-quantum hybrid.
    MlKem768X25519Sha256,
    /// `mlkem768nistp256-sha256`, post-quantum hybrid.
    MlKem768NistP256Sha256,
    /// `mlkem1024nistp384-sha384`, post-quantum hybrid.
    MlKem1024NistP384Sha384,
    /// `sntrup761x25519-sha512` or `sntrup761x25519-sha512@openssh.com`, post-quantum hybrid.
    Sntrup761X25519Sha512,
}

impl KexMethod {
    /// The method of a negotiated algorithm name, when implemented.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            CURVE25519_SHA256 | CURVE25519_SHA256_LIBSSH => Some(Self::Curve25519Sha256),
            ECDH_SHA2_NISTP256 => Some(Self::EcdhSha2NistP256),
            ECDH_SHA2_NISTP384 => Some(Self::EcdhSha2NistP384),
            ECDH_SHA2_NISTP521 => Some(Self::EcdhSha2NistP521),
            DH_GROUP14_SHA256 => Some(Self::DhGroup14Sha256),
            DH_GROUP16_SHA512 => Some(Self::DhGroup16Sha512),
            DH_GROUP18_SHA512 => Some(Self::DhGroup18Sha512),
            MLKEM768X25519_SHA256 => Some(Self::MlKem768X25519Sha256),
            MLKEM768NISTP256_SHA256 => Some(Self::MlKem768NistP256Sha256),
            MLKEM1024NISTP384_SHA384 => Some(Self::MlKem1024NistP384Sha384),
            SNTRUP761X25519_SHA512 | SNTRUP761X25519_SHA512_OPENSSH => Some(Self::Sntrup761X25519Sha512),
            _ => None,
        }
    }

    pub fn hash(self) -> KexHash {
        match self {
            Self::Curve25519Sha256
            | Self::EcdhSha2NistP256
            | Self::DhGroup14Sha256
            | Self::MlKem768X25519Sha256
            | Self::MlKem768NistP256Sha256 => KexHash::Sha256,
            Self::EcdhSha2NistP384 | Self::MlKem1024NistP384Sha384 => KexHash::Sha384,
            Self::EcdhSha2NistP521 | Self::DhGroup16Sha512 | Self::DhGroup18Sha512 | Self::Sntrup761X25519Sha512 => {
                KexHash::Sha512
            }
        }
    }

    /// Whether the method stays secure against a quantum computer, as the hybrids are designed to.
    pub fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::MlKem768X25519Sha256
                | Self::MlKem768NistP256Sha256
                | Self::MlKem1024NistP384Sha384
                | Self::Sntrup761X25519Sha512
        )
    }

    /// The names of the implemented methods, in order of preference: every post-quantum hybrid comes before
    /// every classical method.
    pub const NAMES: &[&str] = &[
        MLKEM768X25519_SHA256,
        MLKEM768NISTP256_SHA256,
        MLKEM1024NISTP384_SHA384,
        SNTRUP761X25519_SHA512,
        SNTRUP761X25519_SHA512_OPENSSH,
        CURVE25519_SHA256,
        CURVE25519_SHA256_LIBSSH,
        ECDH_SHA2_NISTP256,
        ECDH_SHA2_NISTP384,
        ECDH_SHA2_NISTP521,
        DH_GROUP16_SHA512,
        DH_GROUP18_SHA512,
        DH_GROUP14_SHA256,
    ];
}

/// The shared secret `K`, kept in its wire encoding (an `mpint` for the classic methods), which is what the
/// exchange hash and the key derivation take. Zeroed on drop; `Debug` does not print it.
#[derive(Clone, PartialEq, Eq)]
pub struct SharedSecret {
    encoded: Zeroizing<Vec<u8>>,
}

impl SharedSecret {
    /// `K` as an `mpint` built from unsigned big-endian bytes.
    ///
    /// The encoding is done here rather than with [`Mpint`](ironssh_core::Mpint) so that no copy of the
    /// secret escapes zeroization.
    pub fn from_unsigned_be(bytes: &[u8]) -> Self {
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let magnitude = &bytes[start..];
        let sign_byte = magnitude.first().is_some_and(|&b| b & 0x80 != 0);
        let len = magnitude.len() + usize::from(sign_byte);
        let mut encoded = Zeroizing::new(Vec::with_capacity(4 + len));
        // The secret is at most a few hundred bytes: the length always fits.
        encoded.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
        if sign_byte {
            encoded.push(0);
        }
        encoded.extend_from_slice(magnitude);
        Self { encoded }
    }

    /// `K` as a `string` of these bytes, as the hybrid post-quantum methods encode it.
    pub fn from_string(bytes: &[u8]) -> Self {
        let mut encoded = Zeroizing::new(Vec::with_capacity(4 + bytes.len()));
        encoded.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
        encoded.extend_from_slice(bytes);
        Self { encoded }
    }

    /// The wire encoding of `K`, length included.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// The parts of the exchange hash that every key exchange method shares.
#[derive(Debug, Clone, Copy)]
pub struct Transcript<'a> {
    /// `V_C`: the client's identification line, without CR LF.
    pub client_identification: &'a [u8],
    /// `V_S`: the server's identification line, without CR LF.
    pub server_identification: &'a [u8],
    /// `I_C`: the payload of the client's `SSH_MSG_KEXINIT`, exactly as sent.
    pub client_kexinit: &'a [u8],
    /// `I_S`: the payload of the server's `SSH_MSG_KEXINIT`, exactly as sent.
    pub server_kexinit: &'a [u8],
}

impl Transcript<'_> {
    /// The exchange hash of the ECDH-shaped methods ([RFC 5656] section 4, [RFC 8731] section 3):
    /// `HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)`.
    ///
    /// [RFC 5656]: https://www.rfc-editor.org/rfc/rfc5656#section-4
    /// [RFC 8731]: https://www.rfc-editor.org/rfc/rfc8731#section-3
    pub fn ecdh_exchange_hash(
        &self,
        hash: KexHash,
        host_key: &[u8],
        client_public_key: &[u8],
        server_public_key: &[u8],
        shared_secret: &SharedSecret,
    ) -> CryptoResult<Vec<u8>> {
        let mut buf = WriteBuf::new();
        buf.write_string(self.client_identification)?;
        buf.write_string(self.server_identification)?;
        buf.write_string(self.client_kexinit)?;
        buf.write_string(self.server_kexinit)?;
        buf.write_string(host_key)?;
        buf.write_string(client_public_key)?;
        buf.write_string(server_public_key)?;
        buf.write_slice(shared_secret.encoded());
        let data = Zeroizing::new(buf.into_inner());
        Ok(hash.digest(&data))
    }
}

/// The outcome of a key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexOutput {
    pub shared_secret: SharedSecret,
    /// The exchange hash `H`. The first one of a connection is also the session identifier.
    pub exchange_hash: Vec<u8>,
    pub hash: KexHash,
}

/// An ephemeral X25519 key pair for `curve25519-sha256`, usable by either side.
pub struct Curve25519 {
    secret: StaticSecret,
    public: PublicKey,
}

impl Curve25519 {
    /// Size of a public key and of the shared secret.
    pub const KEY_LEN: usize = 32;

    /// Generates a key pair from the operating system random number generator.
    pub fn generate() -> CryptoResult<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|e| CryptoError::Random { reason: e.to_string() })?;
        Ok(Self::from_secret_bytes(*bytes))
    }

    /// A key pair from a fixed secret scalar, for tests.
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// The public key: `Q_C` for a client, `Q_S` for a server.
    pub fn public_key(&self) -> &[u8; 32] {
        self.public.as_bytes()
    }

    /// The client's `SSH_MSG_KEX_ECDH_INIT`.
    pub fn init_message(&self) -> KexEcdhInit {
        KexEcdhInit {
            client_public_key: self.public_key().to_vec(),
        }
    }

    /// Computes `K` from the peer's public key, rejecting a malformed key and the all-zero result.
    pub fn shared_secret(&self, peer_public_key: &[u8]) -> CryptoResult<SharedSecret> {
        let peer: [u8; 32] = peer_public_key.try_into().map_err(|_| CryptoError::InvalidPublicKey {
            reason: format!("expected 32 bytes, got {}", peer_public_key.len()),
        })?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributory);
        }
        // RFC 8731 section 3.1: the X25519 output is read as a big-endian unsigned integer.
        Ok(SharedSecret::from_unsigned_be(shared.as_bytes()))
    }

    /// The raw X25519 output with the peer's key, rejecting a malformed key and the all-zero result.
    pub(crate) fn raw_shared_secret(&self, peer_public_key: &[u8]) -> CryptoResult<Zeroizing<[u8; 32]>> {
        let peer: [u8; 32] = peer_public_key.try_into().map_err(|_| CryptoError::InvalidPublicKey {
            reason: format!("expected 32 bytes, got {}", peer_public_key.len()),
        })?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributory);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }

    /// Client side: checks the server's `SSH_MSG_KEX_ECDH_REPLY` and computes `K` and `H`.
    ///
    /// `host_key_algorithm` is the negotiated host key algorithm (such as `ssh-ed25519` or `rsa-sha2-256`):
    /// the signature must use it. Returns the server's host key, which the caller must still check against
    /// its known hosts.
    pub fn client_finish(
        &self,
        transcript: &Transcript<'_>,
        reply: &KexEcdhReply,
        host_key_algorithm: &str,
    ) -> CryptoResult<(HostKey, KexOutput)> {
        let shared_secret = self.shared_secret(&reply.server_public_key)?;
        ecdh_client_finish(
            KexMethod::Curve25519Sha256.hash(),
            transcript,
            reply,
            host_key_algorithm,
            self.public_key(),
            shared_secret,
        )
    }

    /// Server side: computes `K` and `H` from the client's `SSH_MSG_KEX_ECDH_INIT` and builds the reply.
    ///
    /// `host_key` is the server's public host key blob (`K_S`); `sign` signs the exchange hash and returns the
    /// signature blob.
    pub fn server_reply(
        &self,
        transcript: &Transcript<'_>,
        init: &KexEcdhInit,
        host_key: &[u8],
        sign: impl FnOnce(&[u8]) -> CryptoResult<Vec<u8>>,
    ) -> CryptoResult<(KexEcdhReply, KexOutput)> {
        let hash = KexMethod::Curve25519Sha256.hash();
        let shared_secret = self.shared_secret(&init.client_public_key)?;
        let exchange_hash = transcript.ecdh_exchange_hash(
            hash,
            host_key,
            &init.client_public_key,
            self.public_key(),
            &shared_secret,
        )?;
        let signature = sign(&exchange_hash)?;
        Ok((
            KexEcdhReply {
                host_key: host_key.to_vec(),
                server_public_key: self.public_key().to_vec(),
                signature,
            },
            KexOutput {
                shared_secret,
                exchange_hash,
                hash,
            },
        ))
    }
}

/// The client side of an ECDH-shaped exchange once `K` is known: computes `H` and checks the server's
/// signature of it.
pub(crate) fn ecdh_client_finish(
    hash: KexHash,
    transcript: &Transcript<'_>,
    reply: &KexEcdhReply,
    host_key_algorithm: &str,
    client_public_key: &[u8],
    shared_secret: SharedSecret,
) -> CryptoResult<(HostKey, KexOutput)> {
    let host_key = HostKey::parse(&reply.host_key)?;
    let exchange_hash = transcript.ecdh_exchange_hash(
        hash,
        &reply.host_key,
        client_public_key,
        &reply.server_public_key,
        &shared_secret,
    )?;
    host_key.verify(host_key_algorithm, &exchange_hash, &reply.signature)?;
    Ok((
        host_key,
        KexOutput {
            shared_secret,
            exchange_hash,
            hash,
        },
    ))
}

macro_rules! nist_secret {
    ($curve:ident, $bytes:expr) => {{
        // Rejection sampling: a random string of the field size is a valid scalar almost always.
        loop {
            let mut bytes = Zeroizing::new(vec![0u8; $bytes]);
            getrandom::fill(bytes.as_mut_slice()).map_err(|e| CryptoError::Random { reason: e.to_string() })?;
            if let Ok(secret) = $curve::SecretKey::from_slice(&bytes) {
                break secret;
            }
        }
    }};
}

enum NistSecret {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
}

/// An ephemeral NIST P-256, P-384 or P-521 key pair for the `ecdh-sha2-nistp*` methods (client side).
pub struct NistEcdh {
    method: KexMethod,
    secret: NistSecret,
    /// The uncompressed SEC1 public point (`Q_C`).
    public: Vec<u8>,
}

impl NistEcdh {
    /// Generates a key pair for `method`, which must be one of the `ecdh-sha2-nistp*` methods.
    pub fn generate(method: KexMethod) -> CryptoResult<Self> {
        let (secret, public) = match method {
            KexMethod::EcdhSha2NistP256 => {
                let secret = nist_secret!(p256, 32);
                let public = secret.public_key().to_sec1_bytes().to_vec();
                (NistSecret::P256(secret), public)
            }
            KexMethod::EcdhSha2NistP384 => {
                let secret = nist_secret!(p384, 48);
                let public = secret.public_key().to_sec1_bytes().to_vec();
                (NistSecret::P384(secret), public)
            }
            KexMethod::EcdhSha2NistP521 => {
                let secret = nist_secret!(p521, 66);
                let public = secret.public_key().to_sec1_bytes().to_vec();
                (NistSecret::P521(secret), public)
            }
            other => return Err(CryptoError::unsupported(format!("{other:?} is not a NIST ECDH method"))),
        };
        Ok(Self { method, secret, public })
    }

    /// `Q_C`, an uncompressed SEC1 point.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    pub fn init_message(&self) -> KexEcdhInit {
        KexEcdhInit {
            client_public_key: self.public.clone(),
        }
    }

    /// Computes `K` (the x coordinate of the shared point) from the peer's SEC1 point, which must be on the
    /// curve.
    pub fn shared_secret(&self, peer_public_key: &[u8]) -> CryptoResult<SharedSecret> {
        Ok(SharedSecret::from_unsigned_be(
            &self.raw_shared_secret(peer_public_key)?,
        ))
    }

    /// The x coordinate of the shared point, as many bytes as the curve's field.
    pub(crate) fn raw_shared_secret(&self, peer_public_key: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let invalid = |e: &dyn fmt::Display| CryptoError::InvalidPublicKey { reason: e.to_string() };
        Ok(match &self.secret {
            NistSecret::P256(secret) => {
                let peer = p256::PublicKey::from_sec1_bytes(peer_public_key).map_err(|e| invalid(&e))?;
                let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Zeroizing::new(shared.raw_secret_bytes().to_vec())
            }
            NistSecret::P384(secret) => {
                let peer = p384::PublicKey::from_sec1_bytes(peer_public_key).map_err(|e| invalid(&e))?;
                let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Zeroizing::new(shared.raw_secret_bytes().to_vec())
            }
            NistSecret::P521(secret) => {
                let peer = p521::PublicKey::from_sec1_bytes(peer_public_key).map_err(|e| invalid(&e))?;
                let shared = p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Zeroizing::new(shared.raw_secret_bytes().to_vec())
            }
        })
    }

    /// Client side: checks the server's `SSH_MSG_KEX_ECDH_REPLY` and computes `K` and `H`.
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

impl fmt::Debug for NistEcdh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NistEcdh")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// The client's ephemeral key for any implemented method, all of which have the ECDH message shape.
#[derive(Debug)]
pub enum EcdhExchange {
    Curve25519(Curve25519),
    Nist(NistEcdh),
    FiniteField(crate::kex_dh::FiniteFieldDh),
    Hybrid(crate::kex_hybrid::Hybrid),
}

impl EcdhExchange {
    pub fn generate(method: KexMethod) -> CryptoResult<Self> {
        match method {
            KexMethod::Curve25519Sha256 => Ok(Self::Curve25519(Curve25519::generate()?)),
            KexMethod::DhGroup14Sha256 | KexMethod::DhGroup16Sha512 | KexMethod::DhGroup18Sha512 => {
                Ok(Self::FiniteField(crate::kex_dh::FiniteFieldDh::generate(method)?))
            }
            KexMethod::MlKem768X25519Sha256
            | KexMethod::MlKem768NistP256Sha256
            | KexMethod::MlKem1024NistP384Sha384
            | KexMethod::Sntrup761X25519Sha512 => Ok(Self::Hybrid(crate::kex_hybrid::Hybrid::generate(method)?)),
            other => Ok(Self::Nist(NistEcdh::generate(other)?)),
        }
    }

    pub fn init_message(&self) -> KexEcdhInit {
        match self {
            Self::Curve25519(exchange) => exchange.init_message(),
            Self::Nist(exchange) => exchange.init_message(),
            Self::FiniteField(exchange) => exchange.init_message(),
            Self::Hybrid(exchange) => exchange.init_message(),
        }
    }

    /// The method this key pair is for.
    pub fn method(&self) -> KexMethod {
        match self {
            Self::Curve25519(_) => KexMethod::Curve25519Sha256,
            Self::Nist(exchange) => exchange.method,
            Self::FiniteField(exchange) => exchange.method(),
            Self::Hybrid(exchange) => exchange.method(),
        }
    }

    /// The public value: `Q_C` / `Q_S` (a curve point), or the content of the `mpint` `e` / `f`. For
    /// the post-quantum hybrids it is the client's `C_INIT` (the server's reply depends on it).
    pub fn public_key(&self) -> &[u8] {
        match self {
            Self::Curve25519(exchange) => exchange.public_key(),
            Self::Nist(exchange) => exchange.public_key(),
            Self::FiniteField(exchange) => exchange.public_key(),
            Self::Hybrid(exchange) => exchange.public_key(),
        }
    }

    fn shared_secret(&self, peer_public_key: &[u8]) -> CryptoResult<SharedSecret> {
        match self {
            Self::Curve25519(exchange) => exchange.shared_secret(peer_public_key),
            Self::Nist(exchange) => exchange.shared_secret(peer_public_key),
            Self::FiniteField(exchange) => exchange.shared_secret(peer_public_key),
            Self::Hybrid(exchange) => exchange.client_shared_secret(peer_public_key),
        }
    }

    /// Server side, for any method: generates the ephemeral key, computes `K` and `H` from the client's init
    /// message and builds the reply.
    /// `host_key` is the server's public host key blob (`K_S`); `sign` signs the exchange hash and returns the
    /// signature blob.
    pub fn server_reply(
        method: KexMethod,
        transcript: &Transcript<'_>,
        init: &KexEcdhInit,
        host_key: &[u8],
        sign: impl FnOnce(&[u8]) -> CryptoResult<Vec<u8>>,
    ) -> CryptoResult<(KexEcdhReply, KexOutput)> {
        let hash = method.hash();
        let (server_public_key, shared_secret) = if method.is_post_quantum() {
            // The server's reply is computed from the client's encapsulation key.
            crate::kex_hybrid::server_encapsulate(method, &init.client_public_key)?
        } else {
            let ephemeral = Self::generate(method)?;
            let shared_secret = ephemeral.shared_secret(&init.client_public_key)?;
            (ephemeral.public_key().to_vec(), shared_secret)
        };
        let exchange_hash = transcript.ecdh_exchange_hash(
            hash,
            host_key,
            &init.client_public_key,
            &server_public_key,
            &shared_secret,
        )?;
        let signature = sign(&exchange_hash)?;
        Ok((
            KexEcdhReply {
                host_key: host_key.to_vec(),
                server_public_key,
                signature,
            },
            KexOutput {
                shared_secret,
                exchange_hash,
                hash,
            },
        ))
    }

    pub fn client_finish(
        &self,
        transcript: &Transcript<'_>,
        reply: &KexEcdhReply,
        host_key_algorithm: &str,
    ) -> CryptoResult<(HostKey, KexOutput)> {
        match self {
            Self::Curve25519(exchange) => exchange.client_finish(transcript, reply, host_key_algorithm),
            Self::Nist(exchange) => exchange.client_finish(transcript, reply, host_key_algorithm),
            Self::FiniteField(exchange) => exchange.client_finish(transcript, reply, host_key_algorithm),
            Self::Hybrid(exchange) => {
                let shared_secret = exchange.client_shared_secret(&reply.server_public_key)?;
                ecdh_client_finish(
                    exchange.method().hash(),
                    transcript,
                    reply,
                    host_key_algorithm,
                    exchange.public_key(),
                    shared_secret,
                )
            }
        }
    }
}

impl fmt::Debug for Curve25519 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Curve25519")
            .field("public", self.public.as_bytes())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    // RFC 7748 section 6.1.
    const ALICE_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    fn pair(secret: &str) -> Curve25519 {
        Curve25519::from_secret_bytes(hex(secret).try_into().unwrap())
    }

    #[test]
    fn rfc7748_vectors() {
        let alice = pair(ALICE_SECRET);
        let bob = pair(BOB_SECRET);
        assert_eq!(alice.public_key().as_slice(), hex(ALICE_PUBLIC));
        assert_eq!(bob.public_key().as_slice(), hex(BOB_PUBLIC));
        let k1 = alice.shared_secret(bob.public_key()).unwrap();
        let k2 = bob.shared_secret(alice.public_key()).unwrap();
        assert_eq!(k1, k2);
        // The shared secret starts with 0x4a (high bit clear): an mpint of 32 bytes, no sign byte.
        let mut expected = vec![0, 0, 0, 32];
        expected.extend(hex(SHARED));
        assert_eq!(k1.encoded(), expected);
        assert_eq!(format!("{k1:?}"), "SharedSecret(<redacted>)");
    }

    #[test]
    fn mpint_encoding_of_k() {
        // A leading byte with the high bit set gets a 0x00 sign byte; leading zeros are dropped.
        let high = SharedSecret::from_unsigned_be(&[0x80, 1]);
        assert_eq!(high.encoded(), [0, 0, 0, 3, 0, 0x80, 1]);
        let leading_zero = SharedSecret::from_unsigned_be(&[0, 0, 0x12]);
        assert_eq!(leading_zero.encoded(), [0, 0, 0, 1, 0x12]);
    }

    #[test]
    fn rejects_bad_public_keys() {
        let alice = pair(ALICE_SECRET);
        assert!(matches!(
            alice.shared_secret(&[0; 31]),
            Err(CryptoError::InvalidPublicKey { .. })
        ));
        // The all-zero point (and the other low-order points) give the all-zero secret.
        assert_eq!(alice.shared_secret(&[0; 32]), Err(CryptoError::NonContributory));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(alice.shared_secret(&one), Err(CryptoError::NonContributory));
    }

    #[test]
    fn generate() {
        let a = Curve25519::generate().unwrap();
        let b = Curve25519::generate().unwrap();
        assert_ne!(a.public_key(), b.public_key());
        assert_eq!(
            a.shared_secret(b.public_key()).unwrap(),
            b.shared_secret(a.public_key()).unwrap()
        );
        assert_eq!(a.init_message().client_public_key, a.public_key());
    }

    /// Expected value computed independently with Python's `hashlib`.
    #[test]
    fn exchange_hash_vector() {
        let transcript = Transcript {
            client_identification: b"SSH-2.0-client",
            server_identification: b"SSH-2.0-server",
            client_kexinit: &[20, 1, 2, 3],
            server_kexinit: &[20, 4, 5, 6],
        };
        let k = SharedSecret::from_unsigned_be(&hex(SHARED));
        let h = transcript
            .ecdh_exchange_hash(KexHash::Sha256, &[0xaa; 3], &hex(ALICE_PUBLIC), &hex(BOB_PUBLIC), &k)
            .unwrap();
        assert_eq!(h, hex(EXCHANGE_HASH));
    }

    const EXCHANGE_HASH: &str = "4daf0dbaf49da31cfd11aae8e8daa755d2186247395884f5752145b76dfd762c";

    #[test]
    fn client_and_server_agree() {
        use ed25519_dalek::{Signer, SigningKey};

        use crate::host_key::{SSH_ED25519, encode_ed25519_public_key, encode_signature};

        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let host_key = encode_ed25519_public_key(signing_key.verifying_key().as_bytes());
        let transcript = Transcript {
            client_identification: b"SSH-2.0-IronSSH_test",
            server_identification: b"SSH-2.0-IronSSH_server",
            client_kexinit: b"\x14client",
            server_kexinit: b"\x14server",
        };

        let client = Curve25519::generate().unwrap();
        let server = Curve25519::generate().unwrap();
        let (reply, server_output) = server
            .server_reply(&transcript, &client.init_message(), &host_key, |h| {
                encode_signature(SSH_ED25519, &signing_key.sign(h).to_bytes())
            })
            .unwrap();
        let (server_key, client_output) = client.client_finish(&transcript, &reply, SSH_ED25519).unwrap();
        assert_eq!(client_output, server_output);
        assert_eq!(server_key.blob(), host_key);
        assert_eq!(client_output.exchange_hash.len(), 32);

        // Any change to the transcript breaks the signature.
        let tampered = Transcript {
            server_kexinit: b"\x14tampered",
            ..transcript
        };
        assert_eq!(
            client.client_finish(&tampered, &reply, SSH_ED25519).unwrap_err(),
            CryptoError::BadSignature
        );
        let mut bad_reply = reply;
        bad_reply.server_public_key = vec![0; 32];
        assert_eq!(
            client.client_finish(&transcript, &bad_reply, SSH_ED25519).unwrap_err(),
            CryptoError::NonContributory
        );
    }

    #[test]
    fn post_quantum_methods_come_first() {
        let methods: Vec<_> = KexMethod::NAMES
            .iter()
            .map(|name| KexMethod::from_name(name).unwrap())
            .collect();
        assert!(methods[0].is_post_quantum());
        assert!(methods.is_sorted_by_key(|method| !method.is_post_quantum()));
        for method in methods {
            assert_eq!(EcdhExchange::generate(method).unwrap().method(), method);
        }
    }

    #[test]
    fn method_names() {
        for name in ["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"] {
            assert_eq!(KexMethod::from_name(name), Some(KexMethod::Sntrup761X25519Sha512));
        }
        assert_eq!(
            KexMethod::from_name("curve25519-sha256"),
            Some(KexMethod::Curve25519Sha256)
        );
        assert_eq!(
            KexMethod::from_name("curve25519-sha256@libssh.org"),
            Some(KexMethod::Curve25519Sha256)
        );
        assert_eq!(KexMethod::from_name("diffie-hellman-group1-sha1"), None);
        assert_eq!(KexHash::Sha256.output_len(), KexHash::Sha256.digest(b"").len());
        assert_eq!(KexHash::Sha512.output_len(), KexHash::Sha512.digest(b"").len());
    }

    #[test]
    fn nist_ecdh_agrees_and_rejects_bad_points() {
        for method in [
            KexMethod::EcdhSha2NistP256,
            KexMethod::EcdhSha2NistP384,
            KexMethod::EcdhSha2NistP521,
        ] {
            let a = NistEcdh::generate(method).unwrap();
            let b = NistEcdh::generate(method).unwrap();
            assert_eq!(a.public_key()[0], 0x04);
            assert_eq!(
                a.shared_secret(b.public_key()).unwrap(),
                b.shared_secret(a.public_key()).unwrap()
            );
            let mut off_curve = b.public_key().to_vec();
            let last = off_curve.len() - 1;
            off_curve[last] ^= 1;
            assert!(a.shared_secret(&off_curve).is_err());
            assert!(a.shared_secret(&[0x04, 1, 2]).is_err());
            assert!(!format!("{a:?}").contains("secret"));
        }
        assert!(NistEcdh::generate(KexMethod::Curve25519Sha256).is_err());
        assert_eq!(
            KexMethod::from_name(ECDH_SHA2_NISTP384).unwrap().hash(),
            KexHash::Sha384
        );
    }
}
