//! The password of `UserInternal7Information` ([MS-SAMR] 2.2.6.30, 2.2.6.32, 3.2.2.4), encrypted with
//! AEAD-AES-256-CBC-HMAC-SHA512 under the session key of SMB.

use core::fmt;

use aes::Aes256;
use aes::cipher::array::Array;
use aes::cipher::{BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit};
use hmac::{Hmac, Mac as _};
use ironmsrpc_core::{EncodeError, EncodeResult};
use ironmsrpc_ndr::ndr_struct;
use sha2::Sha512;

const BLOCK: usize = 16;
/// `SAM_MAX_PASSWORD_LENGTH`, in characters.
const MAX_PASSWORD: usize = 256;
/// `SAMPR_USER_PASSWORD_AES`: the length of the password, then its buffer.
const CLEAR_SIZE: usize = 2 + 2 * MAX_PASSWORD;
/// `SAM_AES256_ENC_KEY_STRING` and `SAM_AES256_MAC_KEY_STRING`, with their NUL.
const ENC_KEY_LABEL: &[u8] = b"Microsoft SAM encryption key AEAD-AES-256-CBC-HMAC-SHA512 16\0";
const MAC_KEY_LABEL: &[u8] = b"Microsoft SAM MAC key AEAD-AES-256-CBC-HMAC-SHA512 16\0";
/// `versionbyte`, and its length.
const VERSION: &[u8] = &[1];
const VERSION_LENGTH: &[u8] = &[1];

ndr_struct! {
    /// `SAMPR_ENCRYPTED_PASSWORD_AES`.
    #[derive(Clone, PartialEq, Eq)]
    pub struct EncryptedPassword {
        pub auth_data: [u8; 64],
        /// The initialization vector.
        pub salt: [u8; 16],
        pub cipher_size: u32,
        pub cipher: Option<Vec<u8>>,
        /// Not used here: the key is not derived from a password.
        pub pbkdf2_iterations: u64,
    }
}

impl fmt::Debug for EncryptedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedPassword").finish_non_exhaustive()
    }
}

ndr_struct! {
    /// `SAMPR_USER_INTERNAL7_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UserPassword {
        pub password: EncryptedPassword,
        /// Whether the user has to change it at the next logon.
        pub password_expired: bool,
    }
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes any key"));
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The cipher and the MAC key for a session key.
fn keys(session_key: &[u8]) -> (Aes256, [u8; 64]) {
    let encryption = hmac_sha512(session_key, &[ENC_KEY_LABEL]);
    let cipher = Aes256::new_from_slice(encryption.split_at(32).0).unwrap_or_else(|_| unreachable!("32 bytes"));
    (cipher, hmac_sha512(session_key, &[MAC_KEY_LABEL]))
}

fn random(buffer: &mut [u8]) -> EncodeResult<()> {
    getrandom::fill(buffer)
        .map_err(|e| EncodeError::invalid_field("SAMPR_ENCRYPTED_PASSWORD_AES", "Salt", format!("no randomness: {e}")))
}

impl EncryptedPassword {
    /// Encrypts a password of at most 256 characters with the session key of SMB.
    pub fn encrypt(password: &str, session_key: &[u8]) -> EncodeResult<Self> {
        let password: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let too_long =
            || EncodeError::invalid_field("SAMPR_USER_PASSWORD_AES", "PasswordLength", "more than 256 characters");
        if password.len() > 2 * MAX_PASSWORD {
            return Err(too_long());
        }
        let length = u16::try_from(password.len()).map_err(|_| too_long())?;
        // Random bytes after the password, then the padding of PKCS #7.
        let mut filler = vec![0; CLEAR_SIZE - 2 - password.len()];
        random(&mut filler)?;
        let mut data = Vec::with_capacity(CLEAR_SIZE + BLOCK);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&password);
        data.extend_from_slice(&filler);
        let padding = BLOCK - data.len() % BLOCK;
        data.resize(data.len() + padding, u8::try_from(padding).unwrap_or_default());

        let mut salt = [0; BLOCK];
        random(&mut salt)?;
        Ok(Self::seal(&mut data, salt, session_key))
    }

    /// Encrypts whole blocks in place.
    fn seal(data: &mut [u8], salt: [u8; BLOCK], session_key: &[u8]) -> Self {
        let (cipher, mac_key) = keys(session_key);
        let mut previous = salt;
        for block in data.as_chunks_mut::<BLOCK>().0 {
            for (byte, before) in block.iter_mut().zip(previous) {
                *byte ^= before;
            }
            let mut array = Array::from(*block);
            cipher.encrypt_block(&mut array);
            *block = array.into();
            previous = *block;
        }
        Self {
            auth_data: hmac_sha512(&mac_key, &[VERSION, &salt, data, VERSION_LENGTH]),
            salt,
            cipher_size: u32::try_from(data.len()).unwrap_or(u32::MAX),
            cipher: Some(data.to_vec()),
            pbkdf2_iterations: 0,
        }
    }

    /// Decrypts the password, for tests and servers; `None` if it was altered, or encrypted with another key.
    pub fn decrypt(&self, session_key: &[u8]) -> Option<String> {
        let (cipher, mac_key) = keys(session_key);
        let mut data = self.cipher.clone()?;
        let expected = hmac_sha512(&mac_key, &[VERSION, &self.salt, &data, VERSION_LENGTH]);
        let difference = expected.iter().zip(self.auth_data).fold(0, |acc, (a, b)| acc | (a ^ b));
        if difference != 0 || !data.len().is_multiple_of(BLOCK) {
            return None;
        }
        let mut previous = self.salt;
        for block in data.as_chunks_mut::<BLOCK>().0 {
            let encrypted = *block;
            let mut array = Array::from(encrypted);
            cipher.decrypt_block(&mut array);
            *block = array.into();
            for (byte, before) in block.iter_mut().zip(previous) {
                *byte ^= before;
            }
            previous = encrypted;
        }
        let (length, buffer) = data.split_first_chunk()?;
        let password = buffer.get(..usize::from(u16::from_le_bytes(*length)))?;
        if data.len() < CLEAR_SIZE || !password.len().is_multiple_of(2) {
            return None;
        }
        let units: Vec<u16> = password
            .as_chunks()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        String::from_utf16(&units).ok()
    }
}
