//! The secure channel of a computer with a domain controller ([MS-NRPC] 3.1.4), with AES only: the session key, the
//! credentials that prove it, and the authenticators of the calls.
//!
//! The older forms, with DES, MD5 and RC4, are not here, and neither side can be brought to use them.

use core::fmt;

use aes::Aes128;
use aes::cipher::array::Array;
use aes::cipher::{BlockCipherEncrypt as _, KeyInit};
use hmac::{Hmac, Mac as _};
use ironmsrpc_core::{EncodeError, EncodeResult};
use ironmsrpc_ndr::ndr_struct;
use sha2::Sha256;

/// `NETLOGON_CREDENTIAL`: a challenge, or a credential.
pub type Credential = [u8; 8];

/// What both sides can do ([MS-NRPC] 3.1.4.2).
pub mod negotiate {
    /// G: validation information of any level.
    pub const ANY_VALIDATION: u32 = 0x0000_0040;
    /// L: several calls at once.
    pub const CONCURRENT_CALLS: u32 = 0x0000_0800;
    /// P: transitive trusts.
    pub const TRANSITIVE_TRUSTS: u32 = 0x0000_8000;
    /// T: trusts between forests.
    pub const FOREST_TRUSTS: u32 = 0x0008_0000;
    /// U: the server ignores its emulation of Windows NT 4.
    pub const NO_NT4_EMULATION: u32 = 0x0010_0000;
    /// W: AES and SHA-2.
    pub const AES: u32 = 0x0100_0000;
    /// Y: secure RPC.
    pub const SECURE_RPC: u32 = 0x4000_0000;

    /// Without these there is no secure channel.
    pub const REQUIRED: u32 = ANY_VALIDATION | AES | SECURE_RPC;
    /// What this crate offers: neither RC4 (C) nor the session key of MD5 (O).
    pub const OFFERED: u32 = REQUIRED | CONCURRENT_CALLS | TRANSITIVE_TRUSTS | FOREST_TRUSTS | NO_NT4_EMULATION;
}

ndr_struct! {
    /// `NETLOGON_AUTHENTICATOR`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Authenticator {
        pub credential: [u8; 8],
        /// Seconds since 1970.
        pub timestamp: u32,
    }
}

/// A key, overwritten when dropped and never shown.
#[derive(Clone)]
pub struct Key([u8; 16]);

impl Key {
    pub fn new(key: [u8; 16]) -> Self {
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.fill(0);
        // The compiler could leave out a write that nothing reads.
        core::hint::black_box(&mut self.0);
    }
}

/// In a time that does not depend on where they differ.
pub(crate) fn same(a: &[u8; 8], b: &[u8; 8]) -> bool {
    core::hint::black_box(a.iter().zip(b).fold(0, |acc, (a, b)| acc | (a ^ b))) == 0
}

pub(crate) fn random() -> EncodeResult<[u8; 8]> {
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes)
        .map_err(|e| EncodeError::invalid_field("NETLOGON_CREDENTIAL", "data", format!("no randomness: {e}")))?;
    Ok(bytes)
}

/// Whether the first 5 bytes are all the same, such as zeros: with the fixed initialization vector of the credentials, one
/// of 256 keys encrypts zeros to zeros, so that such a challenge can be answered without the key ([MS-NRPC] 3.1.4.1).
pub fn is_weak(credential: &Credential) -> bool {
    let [first, rest @ .., _, _, _] = credential;
    rest.iter().all(|byte| byte == first)
}

/// A random challenge that is not [weak](is_weak).
pub fn challenge() -> EncodeResult<Credential> {
    loop {
        let challenge = random()?;
        if !is_weak(&challenge) {
            return Ok(challenge);
        }
    }
}

fn cipher(key: &[u8; 16]) -> Aes128 {
    Aes128::new(&Array::from(*key))
}

/// AES-128 in 8-bit CFB mode. The register is the initialization vector, and then what goes on with the next data.
pub(crate) struct Cfb8 {
    cipher: Aes128,
    register: [u8; 16],
}

impl Cfb8 {
    pub(crate) fn new(key: &[u8; 16], register: [u8; 16]) -> Self {
        Self {
            cipher: cipher(key),
            register,
        }
    }

    /// With 8 bytes, twice, as the initialization vector.
    #[cfg(any(feature = "tokio", feature = "server"))]
    pub(crate) fn twice(key: &[u8; 16], half: [u8; 8]) -> Self {
        let mut register = [0; 16];
        register.as_chunks_mut().0.fill(half);
        Self::new(key, register)
    }

    fn apply(&mut self, data: &mut [u8], is_encrypting: bool) {
        for byte in data {
            let mut block = Array::from(self.register);
            self.cipher.encrypt_block(&mut block);
            let [stream, ..]: [u8; 16] = block.into();
            let input = *byte;
            *byte ^= stream;
            self.register.rotate_left(1);
            let [.., last] = &mut self.register;
            *last = if is_encrypting { *byte } else { input };
        }
    }

    pub(crate) fn encrypt(&mut self, data: &mut [u8]) {
        self.apply(data, true);
    }

    #[cfg(any(feature = "tokio", feature = "server"))]
    pub(crate) fn decrypt(&mut self, data: &mut [u8]) {
        self.apply(data, false);
    }
}

pub(crate) fn hmac_sha256(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes any key"));
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// `ComputeSessionKey` with AES (3.1.4.3.1), from the hash of the password
/// (`password_hash` of `ironmsrpc-samr`) and both challenges.
pub fn session_key(password_hash: &Key, client: &Credential, server: &Credential) -> Key {
    let mut hash = hmac_sha256(&password_hash.0, &[client, server]);
    let mut key = Key([0; 16]);
    key.0.copy_from_slice(hash.split_at(16).0);
    hash.fill(0);
    core::hint::black_box(&mut hash);
    key
}

/// `ComputeNetlogonCredential` with AES (3.1.4.4.1).
pub fn credential(key: &Key, input: &Credential) -> Credential {
    let mut output = *input;
    Cfb8::new(&key.0, [0; 16]).encrypt(&mut output);
    output
}

/// The credential that both sides keep, and change with each call that has an authenticator (3.1.4.5).
#[derive(Debug, Clone)]
pub struct Chain {
    key: Key,
    stored: Credential,
}

impl Chain {
    /// `client` is the credential of the client from the start of the channel.
    pub fn new(key: Key, client: Credential) -> Self {
        Self { key, stored: client }
    }

    /// Only the first 4 bytes count, without a carry.
    fn add(&mut self, number: u32) -> Credential {
        let (low, _) = self.stored.as_chunks_mut::<4>();
        if let Some(low) = low.first_mut() {
            *low = u32::from_le_bytes(*low).wrapping_add(number).to_le_bytes();
        }
        credential(&self.key, &self.stored)
    }

    /// The authenticator of a call. The answer goes to [`check_answer`](Self::check_answer) before the next call.
    pub fn authenticator(&mut self, timestamp: u32) -> Authenticator {
        Authenticator {
            credential: self.add(timestamp),
            timestamp,
        }
    }

    /// Whether the server knows the key, and saw all the calls. Otherwise the channel is of no more use.
    #[must_use]
    pub fn check_answer(&mut self, answer: &Authenticator) -> bool {
        same(&self.add(1), &answer.credential)
    }

    /// For the server: the authenticator of its answer, or `None` for a call that it must deny, and that leaves the chain
    /// as it was.
    pub fn accept(&mut self, authenticator: &Authenticator) -> Option<Authenticator> {
        let mut next = self.clone();
        let expected = next.add(authenticator.timestamp);
        if is_weak(&expected) || !same(&expected, &authenticator.credential) {
            return None;
        }
        let answer = Authenticator {
            credential: next.add(1),
            timestamp: 0,
        };
        *self = next;
        Some(answer)
    }
}
