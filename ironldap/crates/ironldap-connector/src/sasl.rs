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

/// The security layer negotiated by a SASL bind: signs and encrypts outgoing messages, verifies and decrypts
/// incoming ones, with the sequence numbers of the security context. Messages must go through it in the order
/// they are sent and received.
#[derive(Debug)]
pub struct SaslLayer {
    sspi: Box<SspiSession>,
    max_buffer: usize,
}

impl SaslLayer {
    pub(crate) fn new(sspi: Box<SspiSession>) -> Self {
        Self {
            sspi,
            max_buffer: DEFAULT_MAX_BUFFER,
        }
    }

    /// The largest SASL buffer [`SaslLayer::buffer_len`] accepts, header excluded.
    pub fn max_buffer(&self) -> usize {
        self.max_buffer
    }

    pub fn set_max_buffer(&mut self, max: usize) {
        self.max_buffer = max;
    }

    /// Protects `plaintext`, one or more encoded `LDAPMessage`s, and returns the SASL buffer to send.
    pub fn wrap(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        // Checked before sealing, which takes a sequence number: the server would refuse every message after one
        // sealed and not sent.
        if plaintext.len().saturating_add(MAX_SEAL_OVERHEAD) > self.max_buffer {
            return Err(ConnectorError::config(format!(
                "message too large: {} bytes",
                plaintext.len()
            )));
        }
        let token = self.sspi.seal(plaintext)?;
        let len = u32::try_from(token.len())
            .ok()
            .filter(|&len| usize::try_from(len).is_ok_and(|len| len <= self.max_buffer))
            .ok_or_else(|| ConnectorError::config(format!("message too large: {} bytes", plaintext.len())))?;
        let mut buffer = Vec::with_capacity(SASL_HEADER_LEN + token.len());
        buffer.extend_from_slice(&len.to_be_bytes());
        buffer.extend_from_slice(&token);
        Ok(buffer)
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
