//! The new password of a user, encrypted under the old one: `SamrUnicodeChangePasswordUser4` ([MS-SAMR] 3.1.5.10.4,
//! 3.2.2.5) with AES, and `SamrUnicodeChangePasswordUser2` (3.1.5.10.3, 2.2.6.21, 3.2.2.1) with RC4 and DES.
//!
//! The protocol prescribes MD4, RC4 and DES. They are broken: what is here exists for these two calls only, and nothing
//! else may use it.

use core::fmt;

use des::Des;
use des::cipher::array::Array;
use des::cipher::{BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit};
use hmac::{Hmac, Mac as _};
use ironmsrpc_core::{EncodeError, EncodeResult};
use ironmsrpc_ndr::ndr_struct;
use md4::{Digest as _, Md4};
use sha2::Sha512;

use crate::password::{EncryptedPassword, MAX_PASSWORD, Wiped, random, same, utf16, utf16_to_string};

/// The iterations of PBKDF2. The server takes 5000 to 1,000,000: more make it slower to guess the old password from what
/// was sent, and each takes both sides some time.
const ITERATIONS: u32 = 100_000;
const MIN_ITERATIONS: u32 = 5000;
const MAX_ITERATIONS: u32 = 1_000_000;

type NtHash = Wiped<[u8; 16]>;

/// `NTOWFv1`: MD4 over the characters of the password.
fn nt_hash(password: &str) -> NtHash {
    Wiped(Md4::digest(&utf16(password).0).into())
}

/// The hash of a password that Active Directory keeps (`NTOWFv1`, MD4): the shared secret of a Netlogon secure channel
/// ([MS-NRPC] 3.1.4.3.1). Whoever has it needs no password.
pub fn password_hash(password: &str) -> [u8; 16] {
    nt_hash(password).0
}

/// PBKDF2 with HMAC-SHA512 ([RFC 8018] 5.2), for a key of 16 bytes, which its first block has.
fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> Wiped<[u8; 16]> {
    let keyed =
        <Hmac<Sha512> as KeyInit>::new_from_slice(password).unwrap_or_else(|_| unreachable!("HMAC takes any key"));
    let mut first = keyed.clone();
    first.update(salt);
    first.update(&1u32.to_be_bytes());
    let mut block: Wiped<[u8; 64]> = Wiped(first.finalize().into_bytes().into());
    let mut key = Wiped([0; 16]);
    key.0.copy_from_slice(block.0.split_at(16).0);
    for _ in 1..iterations {
        let mut next = keyed.clone();
        next.update(&block.0);
        block = Wiped(next.finalize().into_bytes().into());
        for (byte, other) in key.0.iter_mut().zip(&block.0) {
            *byte ^= other;
        }
    }
    key
}

/// RC4 with a key of its own for each message: encrypts and decrypts.
fn rc4(key: &[u8; 16], data: &mut [u8]) {
    let mut state = Wiped([0u8; 256]);
    for (i, value) in (0..=u8::MAX).zip(&mut state.0) {
        *value = i;
    }
    let at = |state: &[u8; 256], i: u8| state.get(usize::from(i)).copied().unwrap_or_default();
    let mut j = 0u8;
    for (i, key) in (0..=u8::MAX).zip(key.iter().cycle()) {
        j = j.wrapping_add(at(&state.0, i)).wrapping_add(*key);
        state.0.swap(usize::from(i), usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    for byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(at(&state.0, i));
        state.0.swap(usize::from(i), usize::from(j));
        *byte ^= at(&state.0, at(&state.0, i).wrapping_add(at(&state.0, j)));
    }
}

/// DES in ECB mode with a key of 7 bytes, each 7 bits of which are a byte of the DES key, whose parity bits DES ignores.
fn des(key: &[u8]) -> Des {
    let bits = key.iter().fold(0u64, |bits, &byte| (bits << 8) | u64::from(byte));
    let mut key = Wiped([0; 8]);
    for (i, byte) in key.0.iter_mut().rev().enumerate() {
        *byte = (((bits >> (7 * i)) & 0x7F) << 1) as u8;
    }
    Des::new(&Array::from(key.0))
}

/// `ENCRYPTED_NT_OWF_PASSWORD`: a hash, each half of which is encrypted with 7 bytes of another.
fn crypt_hash(hash: &[u8; 16], key: &NtHash, is_encrypting: bool) -> NtHash {
    let mut result = Wiped(*hash);
    for (block, key) in result.0.as_chunks_mut::<8>().0.iter_mut().zip(key.0.chunks(7)) {
        let mut array = Array::from(*block);
        if is_encrypting {
            des(key).encrypt_block(&mut array);
        } else {
            des(key).decrypt_block(&mut array);
        }
        *block = array.into();
    }
    result
}

impl EncryptedPassword {
    /// Encrypts a new password of at most 256 characters with a key that comes from the old one, for
    /// `SamrUnicodeChangePasswordUser4`.
    pub fn encrypt_with_old_password(new: &str, old: &str) -> EncodeResult<Self> {
        let mut salt = [0; 16];
        random(&mut salt)?;
        let key = pbkdf2(&nt_hash(old).0, &salt, ITERATIONS);
        let mut encrypted = Self::encrypt_with_salt(new, salt, &key.0)?;
        encrypted.pbkdf2_iterations = u64::from(ITERATIONS);
        Ok(encrypted)
    }

    /// The new password, for tests and servers; `None` if it was altered, or if the old one is another.
    pub fn decrypt_with_old_password(&self, old: &str) -> Option<String> {
        let iterations = u32::try_from(self.pbkdf2_iterations).ok()?;
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return None;
        }
        self.decrypt(&pbkdf2(&nt_hash(old).0, &self.salt, iterations).0)
    }
}

/// `SAMPR_ENCRYPTED_USER_PASSWORD`: the characters at the end of a buffer, then their length.
const BUFFER: usize = 2 * MAX_PASSWORD;
const BUFFER_AND_LENGTH: usize = BUFFER + 4;

ndr_struct! {
    /// `SAMPR_ENCRYPTED_USER_PASSWORD`: a password, encrypted with RC4.
    #[derive(Clone, PartialEq, Eq)]
    pub struct EncryptedUserPassword {
        pub buffer: [u8; BUFFER_AND_LENGTH],
    }
}

impl Default for EncryptedUserPassword {
    fn default() -> Self {
        Self {
            buffer: [0; BUFFER_AND_LENGTH],
        }
    }
}

impl fmt::Debug for EncryptedUserPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedUserPassword").finish_non_exhaustive()
    }
}

/// The passwords in `SamrUnicodeChangePasswordUser2`.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyEncryptedPassword {
    /// `NewPasswordEncryptedWithOldNt`: with RC4.
    pub new_password: Option<EncryptedUserPassword>,
    /// `OldNtOwfPasswordEncryptedWithNewNt`: with DES.
    pub old_hash: Option<[u8; 16]>,
}

impl fmt::Debug for LegacyEncryptedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyEncryptedPassword").finish_non_exhaustive()
    }
}

impl LegacyEncryptedPassword {
    /// Encrypts a new password of at most 256 characters with the hash of the old one, and that hash with the new one.
    pub fn encrypt(new: &str, old: &str) -> EncodeResult<Self> {
        let password = utf16(new);
        let too_long =
            || EncodeError::invalid_field("SAMPR_ENCRYPTED_USER_PASSWORD", "Length", "more than 256 characters");
        let start = BUFFER.checked_sub(password.0.len()).ok_or_else(too_long)?;
        let length = u32::try_from(password.0.len()).map_err(|_| too_long())?;
        let mut clear = Wiped([0; BUFFER_AND_LENGTH]);
        let (buffer, end) = clear.0.split_at_mut(BUFFER);
        let (filler, characters) = buffer.split_at_mut(start);
        random(filler)?;
        characters.copy_from_slice(&password.0);
        end.copy_from_slice(&length.to_le_bytes());

        let old = nt_hash(old);
        rc4(&old.0, &mut clear.0);
        Ok(Self {
            new_password: Some(EncryptedUserPassword { buffer: clear.0 }),
            old_hash: Some(crypt_hash(&old.0, &nt_hash(new), true).0),
        })
    }

    /// The new password, for tests and servers; `None` if the old one is another.
    pub fn decrypt(&self, old: &str) -> Option<String> {
        let old = nt_hash(old);
        let mut clear = Wiped(self.new_password.as_ref()?.buffer);
        rc4(&old.0, &mut clear.0);
        let (buffer, length) = clear.0.split_last_chunk()?;
        let length = usize::try_from(u32::from_le_bytes(*length)).ok()?;
        let password = utf16_to_string(buffer.get(BUFFER.checked_sub(length)?..)?)?;
        let sent = crypt_hash(&self.old_hash?, &nt_hash(&password), false);
        same(&sent.0, &old.0).then_some(password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Vectors of others: [MS-NLMP] 4.2.2.1.2 for the hash, the usual ones of PBKDF2-HMAC-SHA512 and of RC4, and the LM
    /// hash of `WELCOME`, which uses DES with the same keys.
    #[test]
    fn primitives() {
        assert_eq!(hex(&nt_hash("Password").0), "a4f49c406510bdcab6824ee7c30fd852");
        assert_eq!(hex(&nt_hash("").0), "31d6cfe0d16ae931b73c59d7e0c089c0");
        for (iterations, key) in [
            (1, "867f70cf1ade02cff3752599a3a53dc4"),
            (2, "e1d9c16aa681708a45f5c7c4e215ceb6"),
            (4096, "d197b1b33db0143e018b12f3d1d1479e"),
        ] {
            assert_eq!(hex(&pbkdf2(b"password", b"salt", iterations).0), key);
        }
        // RFC 6229: the key 0102...10, the first 16 bytes of the stream.
        let mut stream = [0; 16];
        rc4(&core::array::from_fn(|i| i as u8 + 1), &mut stream);
        assert_eq!(hex(&stream), "9ac7cc9a609d1ef7b2932899cde41b97");
        let mut block = Array::from(*b"KGS!@#$%");
        des(b"WELCOME").encrypt_block(&mut block);
        assert_eq!(hex(&block), "c23413a8a1e7665f");
    }

    /// The features of the crates: without them this does not compile.
    #[test]
    fn keys_are_cleared() {
        fn check<T: des::cipher::zeroize::ZeroizeOnDrop>() {}
        check::<Des>();
        check::<aes::Aes256>();
    }

    #[test]
    fn both_ways() {
        let longest = "x".repeat(MAX_PASSWORD);
        for new in ["", "N\u{e9}w \u{1f511}", &longest] {
            let aes = EncryptedPassword::encrypt_with_old_password(new, "Old").unwrap();
            assert_eq!(aes.decrypt_with_old_password("Old").as_deref(), Some(new));
            assert_eq!(aes.decrypt_with_old_password("old"), None);
            let legacy = LegacyEncryptedPassword::encrypt(new, "Old").unwrap();
            assert_eq!(legacy.decrypt("Old").as_deref(), Some(new));
            assert_eq!(legacy.decrypt("old"), None);
            assert_eq!(format!("{legacy:?}"), "LegacyEncryptedPassword { .. }");
        }
        let too_long = "x".repeat(MAX_PASSWORD + 1);
        assert!(EncryptedPassword::encrypt_with_old_password(&too_long, "Old").is_err());
        assert!(LegacyEncryptedPassword::encrypt(&too_long, "Old").is_err());

        // What a client may not make the server do.
        let mut aes = EncryptedPassword::encrypt_with_old_password("New", "Old").unwrap();
        for iterations in [0, 4999, 1_000_001, u64::MAX] {
            aes.pbkdf2_iterations = iterations;
            assert_eq!(aes.decrypt_with_old_password("Old"), None);
        }
        // The hash of the old password has to be that of the account too.
        let mut legacy = LegacyEncryptedPassword::encrypt("New", "Old").unwrap();
        legacy.old_hash = Some([0; 16]);
        assert_eq!(legacy.decrypt("Old"), None);
        legacy.old_hash = None;
        assert_eq!(legacy.decrypt("Old"), None);
    }
}
