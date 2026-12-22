//! Packet protection: the ciphers and MACs of the binary packet protocol.
//!
//! - `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com` ([RFC 5647] with OpenSSH's names): the length is
//!   sent in the clear as additional data, the 12-byte nonce is the derived IV whose last 8 bytes count
//!   packets.
//! - `chacha20-poly1305@openssh.com` (OpenSSH `PROTOCOL.chacha20poly1305`): the 64-byte key splits into a
//!   main key and a key that encrypts the length alone; the nonce is the sequence number.
//! - `aes128-ctr`, `aes256-ctr` ([RFC 4344]) with `hmac-sha2-256-etm@openssh.com` or
//!   `hmac-sha2-512-etm@openssh.com`: encrypt-then-MAC, the length in the clear and covered by the MAC;
//!   or with `hmac-sha2-256` / `hmac-sha2-512` ([RFC 6668]): the whole packet, length included, is
//!   encrypted, and the MAC covers the plaintext.
//!
//! A [`PacketSealer`] encrypts the plaintext packets that [`ironssh_pdu::encode_packet`] writes and appends
//! the tag; a [`PacketOpener`] reads the length of an incoming packet, then authenticates and decrypts it in
//! place so that [`ironssh_pdu::decode_packet`] can read it.
//!
//! [RFC 5647]: https://www.rfc-editor.org/rfc/rfc5647
//! [RFC 4344]: https://www.rfc-editor.org/rfc/rfc4344
//! [RFC 6668]: https://www.rfc-editor.org/rfc/rfc6668

use core::fmt;

use aes::{Aes128, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::{AeadInOut, AesGcm, KeyInit};
use chacha20::ChaCha20Legacy;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hmac::{Hmac, Mac};
use ironssh_pdu::Framing;
use poly1305::Poly1305;
use poly1305::universal_hash::UniversalHash;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{CryptoError, CryptoResult, DirectionKeys, KeySizes};

pub const AES128_GCM: &str = "aes128-gcm@openssh.com";
pub const AES256_GCM: &str = "aes256-gcm@openssh.com";
pub const CHACHA20_POLY1305: &str = "chacha20-poly1305@openssh.com";
pub const AES128_CTR: &str = "aes128-ctr";
pub const AES256_CTR: &str = "aes256-ctr";
pub const HMAC_SHA2_256_ETM: &str = "hmac-sha2-256-etm@openssh.com";
pub const HMAC_SHA2_512_ETM: &str = "hmac-sha2-512-etm@openssh.com";
pub const HMAC_SHA2_256: &str = "hmac-sha2-256";
pub const HMAC_SHA2_512: &str = "hmac-sha2-512";

/// The ciphers this crate implements, in order of preference (for `KEXINIT`).
pub const CIPHERS: &[&str] = &[CHACHA20_POLY1305, AES256_GCM, AES128_GCM, AES256_CTR, AES128_CTR];
/// The MACs this crate implements, in order of preference; only used with the CTR ciphers.
pub const MACS: &[&str] = &[HMAC_SHA2_256_ETM, HMAC_SHA2_512_ETM, HMAC_SHA2_256, HMAC_SHA2_512];

const TAG_LEN: usize = 16;
const LENGTH_LEN: usize = 4;

/// A packet cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Ctr,
    Aes256Ctr,
}

impl CipherAlgorithm {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            AES128_GCM => Self::Aes128Gcm,
            AES256_GCM => Self::Aes256Gcm,
            CHACHA20_POLY1305 => Self::ChaCha20Poly1305,
            AES128_CTR => Self::Aes128Ctr,
            AES256_CTR => Self::Aes256Ctr,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => AES128_GCM,
            Self::Aes256Gcm => AES256_GCM,
            Self::ChaCha20Poly1305 => CHACHA20_POLY1305,
            Self::Aes128Ctr => AES128_CTR,
            Self::Aes256Ctr => AES256_CTR,
        }
    }

    /// Whether the cipher authenticates the packets itself, so that no MAC is negotiated for it.
    pub fn is_aead(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305)
    }

    fn iv_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
            Self::ChaCha20Poly1305 => 0,
            Self::Aes128Ctr | Self::Aes256Ctr => 16,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Ctr => 16,
            Self::Aes256Gcm | Self::Aes256Ctr => 32,
            Self::ChaCha20Poly1305 => 64,
        }
    }

    fn block_size(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => 8,
            _ => 16,
        }
    }
}

/// A MAC for the non-AEAD ciphers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MacAlgorithm {
    HmacSha256Etm,
    HmacSha512Etm,
    HmacSha256,
    HmacSha512,
}

impl MacAlgorithm {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            HMAC_SHA2_256_ETM => Some(Self::HmacSha256Etm),
            HMAC_SHA2_512_ETM => Some(Self::HmacSha512Etm),
            HMAC_SHA2_256 => Some(Self::HmacSha256),
            HMAC_SHA2_512 => Some(Self::HmacSha512),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::HmacSha256Etm => HMAC_SHA2_256_ETM,
            Self::HmacSha512Etm => HMAC_SHA2_512_ETM,
            Self::HmacSha256 => HMAC_SHA2_256,
            Self::HmacSha512 => HMAC_SHA2_512,
        }
    }

    /// Encrypt-then-MAC: the length stays in the clear and the MAC covers the ciphertext.
    pub fn is_etm(self) -> bool {
        matches!(self, Self::HmacSha256Etm | Self::HmacSha512Etm)
    }

    /// Key length and tag length.
    fn len(self) -> usize {
        match self {
            Self::HmacSha256Etm | Self::HmacSha256 => 32,
            Self::HmacSha512Etm | Self::HmacSha512 => 64,
        }
    }
}

/// The algorithms of one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirectionAlgorithms {
    pub cipher: CipherAlgorithm,
    /// Required with a CTR cipher, ignored with an AEAD cipher.
    pub mac: Option<MacAlgorithm>,
}

impl DirectionAlgorithms {
    /// The key sizes to derive for these algorithms.
    pub fn key_sizes(&self) -> KeySizes {
        KeySizes {
            iv_len: self.cipher.iv_len(),
            key_len: self.cipher.key_len(),
            mac_key_len: if self.cipher.is_aead() {
                0
            } else {
                self.mac.map_or(0, MacAlgorithm::len)
            },
        }
    }

    /// The packet framing under these algorithms.
    pub fn framing(&self) -> Framing {
        let mac_len = if self.cipher.is_aead() {
            TAG_LEN
        } else {
            self.mac.map_or(0, MacAlgorithm::len)
        };
        Framing {
            block_size: self.cipher.block_size(),
            mac_len,
            // Only the encrypt-and-MAC MACs encrypt the length with the rest of the packet.
            length_aligned: !self.cipher.is_aead() && self.mac.is_some_and(|mac| !mac.is_etm()),
        }
    }
}

enum State {
    None,
    Gcm128 {
        key: Zeroizing<Vec<u8>>,
        nonce: [u8; 12],
    },
    Gcm256 {
        key: Zeroizing<Vec<u8>>,
        nonce: [u8; 12],
    },
    ChaCha {
        main_key: Zeroizing<[u8; 32]>,
        length_key: Zeroizing<[u8; 32]>,
    },
    Ctr128 {
        cipher: Box<ctr::Ctr128BE<Aes128>>,
        mac: Etm,
    },
    Ctr256 {
        cipher: Box<ctr::Ctr128BE<Aes256>>,
        mac: Etm,
    },
}

struct Etm {
    algorithm: MacAlgorithm,
    key: Zeroizing<Vec<u8>>,
}

impl Etm {
    fn is_etm(&self) -> bool {
        self.algorithm.is_etm()
    }

    fn compute(&self, seq: u32, data: &[u8]) -> Vec<u8> {
        // HMAC takes keys of any length: `new_from_slice` cannot fail.
        match self.algorithm {
            MacAlgorithm::HmacSha256Etm | MacAlgorithm::HmacSha256 => {
                let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).unwrap_or_else(|_| unreachable!());
                mac.update(&seq.to_be_bytes());
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            MacAlgorithm::HmacSha512Etm | MacAlgorithm::HmacSha512 => {
                let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(&self.key).unwrap_or_else(|_| unreachable!());
                mac.update(&seq.to_be_bytes());
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

impl State {
    fn new(algorithms: Option<DirectionAlgorithms>, keys: Option<&DirectionKeys>) -> CryptoResult<Self> {
        let (Some(algorithms), Some(keys)) = (algorithms, keys) else {
            return Ok(Self::None);
        };
        let sizes = algorithms.key_sizes();
        if keys.iv.len() != sizes.iv_len
            || keys.encryption_key.len() != sizes.key_len
            || keys.integrity_key.len() != sizes.mac_key_len
        {
            return Err(CryptoError::unsupported("key sizes do not match the algorithms"));
        }
        let etm = || {
            algorithms
                .mac
                .map(|algorithm| Etm {
                    algorithm,
                    key: keys.integrity_key.clone(),
                })
                .ok_or_else(|| CryptoError::unsupported("a CTR cipher needs a MAC"))
        };
        let gcm_nonce = || {
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&keys.iv);
            nonce
        };
        Ok(match algorithms.cipher {
            CipherAlgorithm::Aes128Gcm => Self::Gcm128 {
                key: keys.encryption_key.clone(),
                nonce: gcm_nonce(),
            },
            CipherAlgorithm::Aes256Gcm => Self::Gcm256 {
                key: keys.encryption_key.clone(),
                nonce: gcm_nonce(),
            },
            CipherAlgorithm::ChaCha20Poly1305 => {
                let mut main_key = Zeroizing::new([0u8; 32]);
                let mut length_key = Zeroizing::new([0u8; 32]);
                main_key.copy_from_slice(&keys.encryption_key[..32]);
                length_key.copy_from_slice(&keys.encryption_key[32..]);
                Self::ChaCha { main_key, length_key }
            }
            CipherAlgorithm::Aes128Ctr => Self::Ctr128 {
                cipher: Box::new(
                    ctr::Ctr128BE::<Aes128>::new_from_slices(&keys.encryption_key, &keys.iv)
                        .map_err(|_| CryptoError::unsupported("AES-128-CTR key"))?,
                ),
                mac: etm()?,
            },
            CipherAlgorithm::Aes256Ctr => Self::Ctr256 {
                cipher: Box::new(
                    ctr::Ctr128BE::<Aes256>::new_from_slices(&keys.encryption_key, &keys.iv)
                        .map_err(|_| CryptoError::unsupported("AES-256-CTR key"))?,
                ),
                mac: etm()?,
            },
        })
    }
}

/// Applies the key stream to `data` without advancing it.
fn peek_keystream<C: StreamCipher + StreamCipherSeek>(cipher: &mut C, data: &mut [u8]) {
    let position: u64 = cipher.current_pos();
    cipher.apply_keystream(data);
    cipher.seek(position);
}

/// Increments the invocation counter (the last 8 bytes) of a GCM nonce.
fn next_gcm_nonce(nonce: &mut [u8; 12]) {
    let mut counter = [0u8; 8];
    counter.copy_from_slice(&nonce[4..]);
    nonce[4..].copy_from_slice(&u64::from_be_bytes(counter).wrapping_add(1).to_be_bytes());
}

fn chacha(key: &[u8; 32], seq: u32) -> ChaCha20Legacy {
    let nonce = u64::from(seq).to_be_bytes();
    ChaCha20Legacy::new(key.into(), &nonce.into())
}

/// The tag of a packet. The Poly1305 key is the first 32 bytes of the main key stream, at block 0.
fn chacha_poly_tag(main_key: &[u8; 32], seq: u32, data: &[u8]) -> poly1305::Tag {
    let mut poly_key = Zeroizing::new([0u8; 32]);
    chacha(main_key, seq).apply_keystream(poly_key.as_mut_slice());
    let mut mac = Poly1305::new((&*poly_key).into());
    // `compute_unpadded` alone takes one block at a time, which is half as fast.
    let (blocks, rest) = poly1305::Block::slice_as_chunks(data);
    mac.update(blocks);
    mac.compute_unpadded(rest)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn gcm_seal<C: AeadInOut + KeyInit>(key: &[u8], nonce: &[u8; 12], packet: &mut Vec<u8>) -> CryptoResult<()> {
    let cipher = C::new_from_slice(key).map_err(|_| CryptoError::unsupported("AES-GCM key"))?;
    let (aad, data) = packet.split_at_mut(LENGTH_LEN);
    let nonce = aes_gcm::aead::Nonce::<C>::try_from(nonce.as_slice()).map_err(|_| CryptoError::Seal)?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, data.into())
        .map_err(|_| CryptoError::Seal)?;
    packet.extend_from_slice(&tag);
    Ok(())
}

fn gcm_open<C: AeadInOut + KeyInit>(key: &[u8], nonce: &[u8; 12], wire: &mut [u8]) -> CryptoResult<()> {
    let cipher = C::new_from_slice(key).map_err(|_| CryptoError::unsupported("AES-GCM key"))?;
    let tag_start = wire.len() - TAG_LEN;
    let (body, tag) = wire.split_at_mut(tag_start);
    let (aad, data) = body.split_at_mut(LENGTH_LEN);
    let nonce = aes_gcm::aead::Nonce::<C>::try_from(nonce.as_slice()).map_err(|_| CryptoError::Open)?;
    let tag = aes_gcm::aead::Tag::<C>::try_from(&*tag).map_err(|_| CryptoError::Open)?;
    cipher
        .decrypt_inout_detached(&nonce, aad, data.into(), &tag)
        .map_err(|_| CryptoError::Open)
}

/// Protects outgoing packets.
pub struct PacketSealer {
    state: State,
    framing: Framing,
}

impl PacketSealer {
    /// No protection: the state before the first `SSH_MSG_NEWKEYS`.
    pub fn none() -> Self {
        Self {
            state: State::None,
            framing: Framing::INITIAL,
        }
    }

    pub fn new(algorithms: DirectionAlgorithms, keys: &DirectionKeys) -> CryptoResult<Self> {
        Ok(Self {
            state: State::new(Some(algorithms), Some(keys))?,
            framing: algorithms.framing(),
        })
    }

    /// The framing outgoing packets must follow.
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// Encrypts `packet` (a plaintext packet from `encode_packet`, length field included) in place and appends
    /// its tag. `seq` is the packet's sequence number.
    pub fn seal(&mut self, seq: u32, packet: &mut Vec<u8>) -> CryptoResult<()> {
        if packet.len() < LENGTH_LEN {
            return Err(CryptoError::Seal);
        }
        match &mut self.state {
            State::None => {}
            State::Gcm128 { key, nonce } => {
                gcm_seal::<AesGcm<Aes128, U12>>(key, nonce, packet)?;
                next_gcm_nonce(nonce);
            }
            State::Gcm256 { key, nonce } => {
                gcm_seal::<AesGcm<Aes256, U12>>(key, nonce, packet)?;
                next_gcm_nonce(nonce);
            }
            State::ChaCha { main_key, length_key } => {
                chacha(length_key, seq).apply_keystream(&mut packet[..LENGTH_LEN]);
                let mut main = chacha(main_key, seq);
                main.seek(64u64);
                main.apply_keystream(&mut packet[LENGTH_LEN..]);
                let tag = chacha_poly_tag(main_key, seq, packet);
                packet.extend_from_slice(&tag);
            }
            State::Ctr128 { cipher, mac } => {
                let tag = if mac.is_etm() {
                    cipher.apply_keystream(&mut packet[LENGTH_LEN..]);
                    mac.compute(seq, packet)
                } else {
                    let tag = mac.compute(seq, packet);
                    cipher.apply_keystream(packet);
                    tag
                };
                packet.extend_from_slice(&tag);
            }
            State::Ctr256 { cipher, mac } => {
                let tag = if mac.is_etm() {
                    cipher.apply_keystream(&mut packet[LENGTH_LEN..]);
                    mac.compute(seq, packet)
                } else {
                    let tag = mac.compute(seq, packet);
                    cipher.apply_keystream(packet);
                    tag
                };
                packet.extend_from_slice(&tag);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PacketSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketSealer")
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}

/// Authenticates and decrypts incoming packets.
pub struct PacketOpener {
    state: State,
    framing: Framing,
}

impl PacketOpener {
    /// No protection: the state before the first `SSH_MSG_NEWKEYS`.
    pub fn none() -> Self {
        Self {
            state: State::None,
            framing: Framing::INITIAL,
        }
    }

    pub fn new(algorithms: DirectionAlgorithms, keys: &DirectionKeys) -> CryptoResult<Self> {
        Ok(Self {
            state: State::new(Some(algorithms), Some(keys))?,
            framing: algorithms.framing(),
        })
    }

    /// The framing incoming packets follow.
    pub fn framing(&self) -> Framing {
        self.framing
    }

    /// The `packet_length` of the packet whose first 4 bytes are `first`, decrypting it if needed.
    ///
    /// With an encrypt-and-MAC MAC the length is the start of the packet's key stream: it is decrypted here
    /// and the key stream rewound, so that [`open`](Self::open) decrypts the whole packet.
    pub fn packet_length(&mut self, seq: u32, first: [u8; 4]) -> u32 {
        let mut length = first;
        match &mut self.state {
            State::ChaCha { length_key, .. } => chacha(length_key, seq).apply_keystream(&mut length),
            State::Ctr128 { cipher, mac } if !mac.is_etm() => peek_keystream(cipher.as_mut(), &mut length),
            State::Ctr256 { cipher, mac } if !mac.is_etm() => peek_keystream(cipher.as_mut(), &mut length),
            _ => {}
        }
        u32::from_be_bytes(length)
    }

    /// Authenticates and decrypts `wire`, a whole packet with its tag (`4 + packet_length + mac_len` bytes), in
    /// place. Afterwards it holds the plaintext packet (length field included) followed by the unused tag.
    pub fn open(&mut self, seq: u32, wire: &mut [u8]) -> CryptoResult<()> {
        let mac_len = self.framing.mac_len;
        if wire.len() < LENGTH_LEN + mac_len {
            return Err(CryptoError::Open);
        }
        let body_end = wire.len() - mac_len;
        match &mut self.state {
            State::None => {}
            State::Gcm128 { key, nonce } => {
                gcm_open::<AesGcm<Aes128, U12>>(key, nonce, wire)?;
                next_gcm_nonce(nonce);
            }
            State::Gcm256 { key, nonce } => {
                gcm_open::<AesGcm<Aes256, U12>>(key, nonce, wire)?;
                next_gcm_nonce(nonce);
            }
            State::ChaCha { main_key, length_key } => {
                let expected = chacha_poly_tag(main_key, seq, &wire[..body_end]);
                if !constant_time_eq(&expected, &wire[body_end..]) {
                    return Err(CryptoError::Open);
                }
                chacha(length_key, seq).apply_keystream(&mut wire[..LENGTH_LEN]);
                let mut main = chacha(main_key, seq);
                main.seek(64u64);
                main.apply_keystream(&mut wire[LENGTH_LEN..body_end]);
            }
            State::Ctr128 { cipher, mac } => {
                if mac.is_etm() {
                    if !constant_time_eq(&mac.compute(seq, &wire[..body_end]), &wire[body_end..]) {
                        return Err(CryptoError::Open);
                    }
                    cipher.apply_keystream(&mut wire[LENGTH_LEN..body_end]);
                } else {
                    cipher.apply_keystream(&mut wire[..body_end]);
                    if !constant_time_eq(&mac.compute(seq, &wire[..body_end]), &wire[body_end..]) {
                        return Err(CryptoError::Open);
                    }
                }
            }
            State::Ctr256 { cipher, mac } => {
                if mac.is_etm() {
                    if !constant_time_eq(&mac.compute(seq, &wire[..body_end]), &wire[body_end..]) {
                        return Err(CryptoError::Open);
                    }
                    cipher.apply_keystream(&mut wire[LENGTH_LEN..body_end]);
                } else {
                    cipher.apply_keystream(&mut wire[..body_end]);
                    if !constant_time_eq(&mac.compute(seq, &wire[..body_end]), &wire[body_end..]) {
                        return Err(CryptoError::Open);
                    }
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PacketOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketOpener")
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use ironssh_pdu::{WriteBuf, decode_packet, encode_packet};

    use super::*;

    fn keys(algorithms: DirectionAlgorithms, seed: u8) -> DirectionKeys {
        let sizes = algorithms.key_sizes();
        let fill =
            |len: usize, offset: u8| Zeroizing::new((0..len).map(|i| seed ^ offset ^ (i as u8)).collect::<Vec<_>>());
        DirectionKeys {
            iv: fill(sizes.iv_len, 0x10),
            encryption_key: fill(sizes.key_len, 0x20),
            integrity_key: fill(sizes.mac_key_len, 0x30),
        }
    }

    fn all_algorithms() -> Vec<DirectionAlgorithms> {
        let mut out = Vec::new();
        for &cipher in CIPHERS {
            let cipher = CipherAlgorithm::from_name(cipher).unwrap();
            if cipher.is_aead() {
                out.push(DirectionAlgorithms { cipher, mac: None });
            } else {
                for &mac in MACS {
                    out.push(DirectionAlgorithms {
                        cipher,
                        mac: MacAlgorithm::from_name(mac),
                    });
                }
            }
        }
        out
    }

    fn plaintext_packet(framing: &Framing, payload: &[u8]) -> Vec<u8> {
        let padding = vec![0x5a; framing.padding_len(payload.len())];
        let mut dst = WriteBuf::new();
        encode_packet(&mut dst, framing, payload, &padding).unwrap();
        dst.into_inner()
    }

    #[test]
    fn roundtrip_all_algorithms() {
        for algorithms in all_algorithms() {
            let keys = keys(algorithms, 7);
            let mut sealer = PacketSealer::new(algorithms, &keys).unwrap();
            let mut opener = PacketOpener::new(algorithms, &keys).unwrap();
            let framing = sealer.framing();
            assert_eq!(framing, opener.framing());
            for (seq, payload) in [(3u32, b"first".as_slice()), (4, b"second packet, longer"), (5, b"")] {
                let plaintext = plaintext_packet(&framing, payload);
                let mut wire = plaintext.clone();
                sealer.seal(seq, &mut wire).unwrap();
                assert_eq!(wire.len(), plaintext.len() + framing.mac_len, "{algorithms:?}");
                assert_ne!(&wire[4..plaintext.len()], &plaintext[4..], "{algorithms:?}");

                let length = opener.packet_length(seq, wire[..4].try_into().unwrap());
                assert_eq!(length as usize, plaintext.len() - 4, "{algorithms:?}");
                opener.open(seq, &mut wire).unwrap();
                let (packet, consumed) = decode_packet(&wire, &framing).unwrap();
                assert_eq!(packet.payload, payload, "{algorithms:?}");
                assert_eq!(consumed, wire.len());
            }
        }
    }

    #[test]
    fn tampering_is_detected() {
        for algorithms in all_algorithms() {
            let keys = keys(algorithms, 9);
            let framing = algorithms.framing();
            let plaintext = plaintext_packet(&framing, b"payload");
            for index in [0, 5, plaintext.len() - 1, plaintext.len() + 1] {
                let mut sealer = PacketSealer::new(algorithms, &keys).unwrap();
                let mut opener = PacketOpener::new(algorithms, &keys).unwrap();
                let mut wire = plaintext.clone();
                sealer.seal(0, &mut wire).unwrap();
                wire[index] ^= 1;
                assert_eq!(
                    opener.open(0, &mut wire),
                    Err(CryptoError::Open),
                    "{algorithms:?} at {index}"
                );
            }
            // A wrong sequence number fails too.
            let mut sealer = PacketSealer::new(algorithms, &keys).unwrap();
            let mut opener = PacketOpener::new(algorithms, &keys).unwrap();
            let mut wire = plaintext;
            sealer.seal(1, &mut wire).unwrap();
            if algorithms.cipher != CipherAlgorithm::Aes128Gcm && algorithms.cipher != CipherAlgorithm::Aes256Gcm {
                assert_eq!(opener.open(2, &mut wire), Err(CryptoError::Open), "{algorithms:?}");
            }
        }
    }

    #[test]
    fn gcm_nonce_counter() {
        let mut nonce = [0, 0, 0, 1, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        next_gcm_nonce(&mut nonce);
        assert_eq!(nonce, [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0]);
        let mut wrap = [9; 12];
        wrap[4..].copy_from_slice(&[0xff; 8]);
        next_gcm_nonce(&mut wrap);
        assert_eq!(wrap, [9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn names_and_sizes() {
        for &name in CIPHERS {
            assert_eq!(CipherAlgorithm::from_name(name).unwrap().name(), name);
        }
        for &name in MACS {
            assert_eq!(MacAlgorithm::from_name(name).unwrap().name(), name);
        }
        let chacha = DirectionAlgorithms {
            cipher: CipherAlgorithm::ChaCha20Poly1305,
            mac: None,
        };
        assert_eq!(
            chacha.key_sizes(),
            KeySizes {
                iv_len: 0,
                key_len: 64,
                mac_key_len: 0
            }
        );
        let ctr = DirectionAlgorithms {
            cipher: CipherAlgorithm::Aes256Ctr,
            mac: Some(MacAlgorithm::HmacSha512Etm),
        };
        assert_eq!(
            ctr.key_sizes(),
            KeySizes {
                iv_len: 16,
                key_len: 32,
                mac_key_len: 64
            }
        );
        assert_eq!(ctr.framing().mac_len, 64);
        let mut sealer = PacketSealer::none();
        let mut packet = plaintext_packet(&Framing::INITIAL, b"x");
        let before = packet.clone();
        sealer.seal(0, &mut packet).unwrap();
        assert_eq!(packet, before);
    }
}
