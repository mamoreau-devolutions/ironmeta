//! The binary packet protocol ([RFC 4253] section 6), without the ciphers.
//!
//! ```text
//! uint32    packet_length
//! byte      padding_length
//! byte[n1]  payload; n1 = packet_length - padding_length - 1
//! byte[n2]  random padding; n2 = padding_length
//! byte[m]   mac (Message Authentication Code - MAC); m = mac_length
//! ```
//!
//! This module works on plaintext packets: the crypto layer decrypts before [`decode_packet`] and encrypts
//! after [`encode_packet`], and computes or checks the MAC. The padding bytes must be random, so the caller
//! supplies them.
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-6

use ironssh_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, Size, WriteBuf};

/// Size of the `packet_length` field.
pub const PACKET_LENGTH_SIZE: usize = 4;
/// Smallest padding allowed.
pub const MIN_PADDING: usize = 4;
/// Largest padding allowed (`padding_length` is a byte).
pub const MAX_PADDING: usize = 255;
/// Smallest alignment, used by the `none` cipher and stream ciphers.
pub const MIN_BLOCK_SIZE: usize = 8;
/// Largest `packet_length` accepted when decoding, as OpenSSH does. [RFC 4253] requires at least 35000 bytes.
///
/// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-6.1
pub const MAX_PACKET_LENGTH: usize = 256 * 1024;
/// Largest uncompressed payload every implementation must accept ([RFC 4253] section 6.1).
///
/// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-6.1
pub const MIN_SUPPORTED_PAYLOAD: usize = 32768;

/// How packets are framed under the current algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framing {
    /// Cipher block size: the packet must be a multiple of `max(block_size, 8)`.
    pub block_size: usize,
    /// Number of MAC (or AEAD tag) bytes after the packet.
    pub mac_len: usize,
    /// Whether `packet_length` counts towards the alignment. It does not with AEAD ciphers
    /// (`chacha20-poly1305@openssh.com`, AES-GCM) and encrypt-then-MAC MACs, where the length is sent apart
    /// from the encrypted blocks.
    pub length_aligned: bool,
}

impl Framing {
    /// The framing before the first key exchange: no cipher, no MAC.
    pub const INITIAL: Self = Self {
        block_size: MIN_BLOCK_SIZE,
        mac_len: 0,
        length_aligned: true,
    };

    const CTX: &'static str = "Packet";

    fn alignment(&self) -> usize {
        self.block_size.max(MIN_BLOCK_SIZE)
    }

    /// Number of bytes that must be a multiple of the alignment, for a `packet_length`.
    fn aligned_len(&self, packet_length: usize) -> usize {
        if self.length_aligned {
            packet_length + PACKET_LENGTH_SIZE
        } else {
            packet_length
        }
    }

    /// The smallest valid padding length for a payload of `payload_len` bytes.
    pub fn padding_len(&self, payload_len: usize) -> usize {
        let alignment = self.alignment();
        let unpadded = self.aligned_len(1 + payload_len);
        let mut padding = alignment - unpadded % alignment;
        if padding < MIN_PADDING {
            padding += alignment;
        }
        padding
    }

    /// Size on the wire of a packet with this payload and padding, MAC included.
    pub fn wire_len(&self, payload_len: usize, padding_len: usize) -> usize {
        PACKET_LENGTH_SIZE + 1 + payload_len + padding_len + self.mac_len
    }

    /// Size on the wire of the packet announced by `packet_length`, MAC included.
    pub fn wire_len_for(&self, packet_length: u32) -> DecodeResult<usize> {
        let packet_length = packet_length as usize;
        self.check_packet_length(packet_length)?;
        Ok(PACKET_LENGTH_SIZE + packet_length + self.mac_len)
    }

    fn check_packet_length(&self, packet_length: usize) -> DecodeResult<()> {
        if packet_length > MAX_PACKET_LENGTH {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "packet_length",
                format!("{packet_length} exceeds the {MAX_PACKET_LENGTH}-byte limit"),
            ));
        }
        if packet_length < 1 + MIN_PADDING {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "packet_length",
                format!("{packet_length} is too small"),
            ));
        }
        if !self.aligned_len(packet_length).is_multiple_of(self.alignment()) {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "packet_length",
                format!("{packet_length} is not aligned to {} bytes", self.alignment()),
            ));
        }
        Ok(())
    }
}

impl Default for Framing {
    fn default() -> Self {
        Self::INITIAL
    }
}

/// A decoded packet, borrowing from the input. `Debug` prints sizes only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub payload: &'a [u8],
    pub padding: &'a [u8],
    /// The MAC bytes, unchecked.
    pub mac: &'a [u8],
}

impl core::fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Packet")
            .field("payload", &Size(self.payload))
            .field("padding", &Size(self.padding))
            .field("mac", &Size(self.mac))
            .finish()
    }
}

/// Reads the `packet_length` field at the start of `src`.
pub fn peek_packet_length(src: &[u8]) -> DecodeResult<u32> {
    ReadCursor::new(src).read_u32()
}

/// Appends a packet without its MAC to `dst`.
///
/// `padding` must hold random bytes; its length must be at least [`MIN_PADDING`] and keep the packet
/// aligned, which [`Framing::padding_len`] gives.
pub fn encode_packet(dst: &mut WriteBuf, framing: &Framing, payload: &[u8], padding: &[u8]) -> EncodeResult<()> {
    const CTX: &str = Framing::CTX;

    let padding_length =
        u8::try_from(padding.len()).map_err(|_| EncodeError::invalid_field(CTX, "padding", "longer than 255 bytes"))?;
    if padding.len() < MIN_PADDING {
        return Err(EncodeError::invalid_field(CTX, "padding", "shorter than 4 bytes"));
    }
    let packet_length = 1 + payload.len() + padding.len();
    if !framing.aligned_len(packet_length).is_multiple_of(framing.alignment()) {
        return Err(EncodeError::invalid_field(
            CTX,
            "padding",
            format!("the packet is not aligned to {} bytes", framing.alignment()),
        ));
    }
    let packet_length =
        u32::try_from(packet_length).map_err(|_| EncodeError::invalid_field(CTX, "payload", "longer than 4 GiB"))?;
    dst.write_u32(packet_length);
    dst.write_u8(padding_length);
    dst.write_slice(payload);
    dst.write_slice(padding);
    Ok(())
}

/// Decodes the plaintext packet at the start of `src`, followed by its MAC, and returns it with the number
/// of bytes it takes.
///
/// Returns a "not enough bytes" error (see [`DecodeError::is_incomplete`]) until `src` holds the whole
/// packet and MAC.
pub fn decode_packet<'a>(src: &'a [u8], framing: &Framing) -> DecodeResult<(Packet<'a>, usize)> {
    const CTX: &str = Framing::CTX;

    let mut cursor = ReadCursor::new(src);
    let packet_length = cursor.read_u32()?;
    let wire_len = framing.wire_len_for(packet_length)?;
    let packet_length = packet_length as usize;
    if src.len() < wire_len {
        return Err(DecodeError::not_enough_bytes(CTX, src.len(), wire_len));
    }
    let padding_length = usize::from(cursor.read_u8()?);
    if padding_length < MIN_PADDING {
        return Err(DecodeError::invalid_field(
            CTX,
            "padding_length",
            format!("{padding_length} is less than 4"),
        ));
    }
    let payload_len = packet_length
        .checked_sub(1 + padding_length)
        .ok_or_else(|| DecodeError::invalid_field(CTX, "padding_length", "longer than the packet"))?;
    let payload = cursor.read_slice(payload_len)?;
    let padding = cursor.read_slice(padding_length)?;
    let mac = cursor.read_slice(framing.mac_len)?;
    Ok((Packet { payload, padding, mac }, wire_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::hex;

    fn encode(framing: &Framing, payload: &[u8]) -> Vec<u8> {
        let padding = vec![0xee; framing.padding_len(payload.len())];
        let mut dst = WriteBuf::new();
        encode_packet(&mut dst, framing, payload, &padding).unwrap();
        dst.into_inner()
    }

    /// `SSH_MSG_NEWKEYS` before any cipher: the well-known 16-byte packet `0000000c 0a 15` + 10 padding bytes.
    #[test]
    fn newkeys_vector() {
        let bytes = encode(&Framing::INITIAL, &[21]);
        assert_eq!(bytes, hex("0000000c 0a 15 eeeeeeeeeeeeeeeeeeee"));
        let (packet, len) = decode_packet(&bytes, &Framing::INITIAL).unwrap();
        assert_eq!(len, 16);
        assert_eq!(packet.payload, [21]);
        assert_eq!(packet.padding.len(), 10);
        assert!(packet.mac.is_empty());
    }

    #[test]
    fn padding_rules() {
        for block_size in [8, 16] {
            for length_aligned in [true, false] {
                let framing = Framing {
                    block_size,
                    mac_len: 0,
                    length_aligned,
                };
                for payload_len in 0..100 {
                    let padding = framing.padding_len(payload_len);
                    assert!((MIN_PADDING..MIN_PADDING + block_size).contains(&padding));
                    let aligned = 1 + payload_len + padding + if length_aligned { 4 } else { 0 };
                    assert_eq!(aligned % block_size, 0);
                }
            }
        }
    }

    #[test]
    fn aead_framing_with_mac() {
        // chacha20-poly1305@openssh.com: 8-byte alignment without the length, 16-byte tag.
        let framing = Framing {
            block_size: 8,
            mac_len: 16,
            length_aligned: false,
        };
        let mut bytes = encode(&framing, b"hello");
        // packet_length = 1 + 5 + padding, a multiple of 8 -> padding 10, packet_length 16.
        assert_eq!(&bytes[..5], [0, 0, 0, 16, 10]);
        assert!(decode_packet(&bytes, &framing).unwrap_err().is_incomplete());
        bytes.extend([0xaa; 16]);
        bytes.extend([1, 2, 3]);
        let (packet, len) = decode_packet(&bytes, &framing).unwrap();
        assert_eq!(packet.payload, b"hello");
        assert_eq!(packet.mac, [0xaa; 16]);
        assert_eq!(len, 4 + 16 + 16);
        assert_eq!(framing.wire_len(5, 10), len);
        assert_eq!(peek_packet_length(&bytes).unwrap(), 16);
    }

    #[test]
    fn incomplete_input() {
        let bytes = encode(&Framing::INITIAL, b"payload");
        for len in 0..bytes.len() {
            assert!(
                decode_packet(&bytes[..len], &Framing::INITIAL)
                    .unwrap_err()
                    .is_incomplete()
            );
        }
    }

    #[test]
    fn invalid_packets() {
        let framing = Framing::INITIAL;
        // Padding shorter than 4 bytes.
        assert!(
            !decode_packet(&hex("0000000c 03 00000000000000000000 0000"), &framing)
                .unwrap_err()
                .is_incomplete()
        );
        // Padding longer than the packet.
        assert!(decode_packet(&hex("0000000c ff 00000000000000000000 0000"), &framing).is_err());
        // Misaligned.
        assert!(decode_packet(&hex("0000000d 04 00000000000000000000 000000"), &framing).is_err());
        // Too large: rejected before the data arrives.
        let err = decode_packet(&hex("10000000 04"), &framing).unwrap_err();
        assert!(!err.is_incomplete());
    }

    #[test]
    fn encode_checks_padding() {
        let mut dst = WriteBuf::new();
        assert!(encode_packet(&mut dst, &Framing::INITIAL, &[21], &[0; 2]).is_err());
        assert!(encode_packet(&mut dst, &Framing::INITIAL, &[21], &[0; 9]).is_err());
        assert!(encode_packet(&mut dst, &Framing::INITIAL, &[21], &[0; 18]).is_ok());
    }
}
