//! The password of a service's account: clear text over TCP, encrypted with the session key of SMB over a named
//! pipe ([MS-SCMR] 3.1.4.12, [MS-LSAD] 5.1.2).

use core::fmt;

use des::Des;
use des::cipher::array::Array;
use des::cipher::{BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit as _};
use ironmsrpc_core::{EncodeError, EncodeResult};

const BLOCK: usize = 8;
const KEY_BLOCK: usize = 7;
/// `SC_MAX_PWD_SIZE`, in bytes.
const MAX_SIZE: usize = 514;

/// The password of a service's account. Its `Debug` does not show it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServicePassword<'a>(pub &'a str);

impl fmt::Debug for ServicePassword<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServicePassword")
    }
}

impl ServicePassword<'_> {
    /// The password as it goes in a request: UTF-16 with its NUL, encrypted with the session key of SMB for a named
    /// pipe, or in clear text for TCP.
    pub fn encode(&self, session_key: Option<&[u8; 16]>) -> EncodeResult<Vec<u8>> {
        let invalid = |reason: &str| Err(EncodeError::invalid_field("ServicePassword", "lpPassword", reason));
        if self.0.contains('\0') {
            return invalid("a NUL in the password");
        }
        let clear: Vec<u8> = self.0.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        let encoded = match session_key {
            Some(key) => encrypt_secret(&clear, key),
            None => clear,
        };
        if encoded.len() > MAX_SIZE {
            return invalid("the password is too long");
        }
        Ok(encoded)
    }
}

/// `des_ecb_lm`: the 7 bytes of the session key at `position`, spread over the 8 of a DES key, whose parity bits DES
/// ignores.
fn cipher(session_key: &[u8; 16], position: usize) -> Des {
    let bits = session_key
        .iter()
        .skip(position)
        .take(KEY_BLOCK)
        .fold(0u64, |bits, &byte| (bits << 8) | u64::from(byte));
    let mut key = [0; BLOCK];
    for (i, byte) in key.iter_mut().rev().enumerate() {
        *byte = ((bits >> (7 * i)) & 0x7F) as u8;
        *byte <<= 1;
    }
    Des::new(&Array::from(key))
}

/// `AdvanceKey`: the parts wrap once the next one would go past the end of the key.
fn advance(position: usize) -> usize {
    let position = position + KEY_BLOCK;
    let overrun = (position + KEY_BLOCK).saturating_sub(16);
    if overrun > 0 { KEY_BLOCK - overrun } else { position }
}

/// `encrypt_secret`: the length and the version, then the secret padded with zeros, each block of 8 bytes with the
/// next part of the session key.
pub fn encrypt_secret(secret: &[u8], session_key: &[u8; 16]) -> Vec<u8> {
    let length = u32::try_from(secret.len()).unwrap_or(u32::MAX);
    let mut data = Vec::with_capacity(secret.len() + 2 * BLOCK);
    data.extend_from_slice(&length.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(secret);
    data.resize(data.len().next_multiple_of(BLOCK), 0);
    let mut position = 0;
    for block in data.as_chunks_mut::<BLOCK>().0 {
        let mut array = Array::from(*block);
        cipher(session_key, position).encrypt_block(&mut array);
        *block = array.into();
        position = advance(position);
    }
    data
}

/// `decrypt_secret`, for tests and servers; `None` when the version or the length is wrong, as with another key.
pub fn decrypt_secret(encrypted: &[u8], session_key: &[u8; 16]) -> Option<Vec<u8>> {
    let mut data = encrypted.to_vec();
    let mut position = 0;
    for block in data.as_chunks_mut::<BLOCK>().0 {
        let mut array = Array::from(*block);
        cipher(session_key, position).decrypt_block(&mut array);
        *block = array.into();
        position = advance(position);
    }
    let (length, rest) = data.split_first_chunk()?;
    let (version, secret) = rest.split_first_chunk()?;
    let length = usize::try_from(u32::from_le_bytes(*length)).ok()?;
    (u32::from_le_bytes(*version) == 1).then(|| secret.get(..length).map(<[u8]>::to_vec))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The feature of the crate: without it this does not compile.
    #[test]
    fn keys_are_cleared() {
        fn check<T: des::cipher::zeroize::ZeroizeOnDrop>() {}
        check::<Des>();
    }
}
