//! The SASL security layer ([RFC 4422] 3.7, [RFC 4513] 5.2.1.4): after a bind that negotiated one, every
//! message in either direction travels in a SASL buffer, a four-octet big-endian length followed by the
//! protected data.
//!
//! [RFC 4422]: https://www.rfc-editor.org/rfc/rfc4422
//! [RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513

use ironldap_pdu::{DecodeError, DecodeResult};

use crate::sspi_auth::SspiSession;
use crate::{ConnectorError, ConnectorResult};

/// Length of the header of a SASL buffer.
pub const SASL_HEADER_LEN: usize = 4;

/// The largest SASL buffer accepted by default: 10 MB, Active Directory's default `MaxReceiveBuffer`.
pub const DEFAULT_MAX_BUFFER: usize = 10_485_760;

/// More than what sealing adds to a message: 16 bytes for NTLM, under 100 for Kerberos.
const MAX_SEAL_OVERHEAD: usize = 256;

/// Returns the size of the SASL buffer at the start of `bytes`, header included, or a "not enough bytes" error
/// while the header is incomplete. Rejects a buffer larger than `max` (header excluded) or an empty one.
pub fn sasl_buffer_len(bytes: &[u8], max: usize) -> DecodeResult<usize> {
    let Some(header) = bytes.first_chunk::<SASL_HEADER_LEN>() else {
        return Err(DecodeError::not_enough_bytes(
            "SASL buffer",
            bytes.len(),
            SASL_HEADER_LEN,
        ));
    };
    let len = usize::try_from(u32::from_be_bytes(*header)).unwrap_or(usize::MAX);
    if len == 0 || len > max {
        return Err(DecodeError::invalid_field(
            "SASL buffer",
            "length",
            format!("{len} bytes (at most {max})"),
        ));
    }
    Ok(SASL_HEADER_LEN + len)
}

/// The largest SASL buffer the other side accepts, from its part of the `GSSAPI` layer negotiation ([RFC 4752] 3.3): the
/// layers, then the size in three bytes. `None` when it gives no size.
///
/// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
pub(crate) fn peer_max_buffer(negotiation: [u8; 4]) -> Option<usize> {
    let [_, size @ ..] = negotiation;
    let size = size.iter().fold(0, |size, byte| size << 8 | usize::from(*byte));
    (size > 0).then_some(size)
}

/// Protects `plaintext` with `seal` in SASL buffers of at most `max` bytes each (headers excluded): a message may span
/// several.
pub(crate) fn wrap_buffers<E>(
    plaintext: &[u8],
    max: usize,
    mut seal: impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<Vec<u8>, E> {
    // Even without a limit, the length must fit its four bytes.
    let max = max.min(0x7FFF_FFFF).saturating_sub(MAX_SEAL_OVERHEAD).max(1);
    let mut buffers = Vec::with_capacity(plaintext.len() + MAX_SEAL_OVERHEAD);
    for chunk in plaintext.chunks(max) {
        let token = seal(chunk)?;
        buffers.extend_from_slice(&u32::try_from(token.len()).unwrap_or(u32::MAX).to_be_bytes());
        buffers.extend_from_slice(&token);
    }
    Ok(buffers)
}

/// The security layer negotiated by a SASL bind: signs and encrypts outgoing messages, verifies and decrypts
/// incoming ones, with the sequence numbers of the security context. Messages must go through it in the order
/// they are sent and received.
#[derive(Debug)]
pub struct SaslLayer {
    sspi: Box<SspiSession>,
    max_buffer: usize,
    /// The largest SASL buffer the server accepts.
    max_send: usize,
}

impl SaslLayer {
    pub(crate) fn new(sspi: Box<SspiSession>) -> Self {
        Self {
            sspi,
            max_buffer: DEFAULT_MAX_BUFFER,
            max_send: usize::MAX,
        }
    }

    /// Limits the SASL buffers sent to what the server accepts.
    pub(crate) fn with_max_send(mut self, max: Option<usize>) -> Self {
        self.max_send = max.unwrap_or(usize::MAX);
        self
    }

    /// The largest SASL buffer [`SaslLayer::buffer_len`] accepts, header excluded.
    pub fn max_buffer(&self) -> usize {
        self.max_buffer
    }

    pub fn set_max_buffer(&mut self, max: usize) {
        self.max_buffer = max;
    }

    /// Protects `plaintext`, one or more encoded `LDAPMessage`s, and returns the bytes to send: one SASL buffer, or
    /// several when a `GSSAPI` server accepts only smaller ones.
    pub fn wrap(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        // Checked before sealing, which takes a sequence number: the server would refuse every message after one
        // sealed and not sent.
        if plaintext.len().saturating_add(MAX_SEAL_OVERHEAD) > self.max_buffer {
            return Err(ConnectorError::config(format!(
                "message too large: {} bytes",
                plaintext.len()
            )));
        }
        wrap_buffers(plaintext, self.max_send, |chunk| self.sspi.seal(chunk))
    }

    /// The size of the SASL buffer at the start of `bytes` (see [`sasl_buffer_len`]).
    pub fn buffer_len(&self, bytes: &[u8]) -> DecodeResult<usize> {
        sasl_buffer_len(bytes, self.max_buffer)
    }

    /// Verifies and decrypts one complete SASL buffer, header included, and returns its plaintext: the bytes of
    /// one or more `LDAPMessage`s, the last of which may continue in the next buffer.
    pub fn unwrap(&mut self, buffer: &[u8]) -> ConnectorResult<Vec<u8>> {
        let len = self.buffer_len(buffer)?;
        if len != buffer.len() {
            return Err(ConnectorError::protocol(format!(
                "SASL buffer of {len} bytes given {} bytes",
                buffer.len()
            )));
        }
        self.sspi.unseal(&buffer[SASL_HEADER_LEN..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every buffer stays under the size the other side gave, and nothing is lost between them.
    #[test]
    fn buffers_fit_the_peer() {
        assert_eq!(peer_max_buffer([4, 0x01, 0x00, 0x02]), Some(0x1_0002));
        assert_eq!(peer_max_buffer([1, 0, 0, 0]), None);
        let plaintext: Vec<u8> = (0..=255).cycle().take(5000).collect();
        let seal = |chunk: &[u8]| Ok::<_, ()>([&[0xEE; 60], chunk].concat());
        for (max, count) in [(1000, 7), (usize::MAX, 1)] {
            let wrapped = wrap_buffers(&plaintext, max, seal).unwrap();
            let (mut rest, mut plain, mut buffers) = (wrapped.as_slice(), Vec::new(), 0);
            while !rest.is_empty() {
                let (buffer, after) = rest.split_at(sasl_buffer_len(rest, max).unwrap());
                plain.extend_from_slice(&buffer[SASL_HEADER_LEN + 60..]);
                (rest, buffers) = (after, buffers + 1);
            }
            assert_eq!((plain == plaintext, buffers), (true, count));
        }
    }

    #[test]
    fn buffer_lengths() {
        assert!(sasl_buffer_len(&[0, 0, 1], 100).unwrap_err().is_incomplete());
        assert_eq!(sasl_buffer_len(&[0, 0, 0, 5, 1], 100).unwrap(), 9);
        assert!(!sasl_buffer_len(&[0, 0, 0, 0], 100).unwrap_err().is_incomplete());
        assert!(!sasl_buffer_len(&[0, 0, 1, 0], 100).unwrap_err().is_incomplete());
        assert_eq!(
            sasl_buffer_len(&[0, 0x9F, 0xFF, 0xFF], DEFAULT_MAX_BUFFER).unwrap(),
            4 + 0x9F_FFFF
        );
    }
}
