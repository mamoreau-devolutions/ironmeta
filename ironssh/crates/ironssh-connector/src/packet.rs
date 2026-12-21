//! The binary packet layer: sequence numbers, framing and packet protection.

use ironssh_crypto::{PacketOpener, PacketSealer};
use ironssh_pdu::{DecodeErrorKind, WriteBuf, decode_packet, encode_packet};

use crate::compression::{Compression, CompressionState};
use crate::{ConnectorError, ConnectorResult};

pub(crate) struct PacketLayer {
    sealer: PacketSealer,
    opener: PacketOpener,
    compression: CompressionState,
    send_seq: u32,
    recv_seq: u32,
}

impl PacketLayer {
    pub(crate) fn new() -> Self {
        Self {
            sealer: PacketSealer::none(),
            opener: PacketOpener::none(),
            compression: CompressionState::default(),
            send_seq: 0,
            recv_seq: 0,
        }
    }

    /// Frames, protects and appends one payload to `output`.
    pub(crate) fn send(&mut self, payload: &[u8], output: &mut Vec<u8>) -> ConnectorResult<()> {
        let compressed;
        let payload = match self.compression.compressor() {
            Some(compressor) => {
                compressed = compressor.compress(payload)?;
                compressed.as_slice()
            }
            None => payload,
        };
        let framing = self.sealer.framing();
        let mut padding = vec![0u8; framing.padding_len(payload.len())];
        getrandom::fill(&mut padding)
            .map_err(|e| ConnectorError::Crypto(ironssh_crypto::CryptoError::Random { reason: e.to_string() }))?;
        let mut dst = WriteBuf::new();
        encode_packet(&mut dst, &framing, payload, &padding)?;
        let mut packet = dst.into_inner();
        self.sealer.seal(self.send_seq, &mut packet)?;
        self.send_seq = self.send_seq.wrapping_add(1);
        output.extend_from_slice(&packet);
        Ok(())
    }

    /// Takes one whole packet from the front of `input`, returning its sequence number and payload, or `None`
    /// when `input` does not hold a whole packet yet.
    pub(crate) fn receive(&mut self, input: &mut Vec<u8>) -> ConnectorResult<Option<(u32, Vec<u8>)>> {
        let Some(first) = input.get(..4) else {
            return Ok(None);
        };
        let first: [u8; 4] = first.try_into().unwrap_or_else(|_| unreachable!("four bytes"));
        let framing = self.opener.framing();
        let packet_length = self.opener.packet_length(self.recv_seq, first);
        let wire_len = framing.wire_len_for(packet_length)?;
        if input.len() < wire_len {
            return Ok(None);
        }
        let mut wire: Vec<u8> = input.drain(..wire_len).collect();
        self.opener.open(self.recv_seq, &mut wire)?;
        let payload = match decode_packet(&wire, &framing) {
            Ok((packet, _)) => packet.payload.to_vec(),
            Err(e) if matches!(e.kind, DecodeErrorKind::NotEnoughBytes { .. }) => {
                return Err(ConnectorError::protocol("truncated packet"));
            }
            Err(e) => return Err(e.into()),
        };
        let payload = match self.compression.decompressor() {
            Some(decompressor) => decompressor.decompress(&payload)?,
            None => payload,
        };
        let seq = self.recv_seq;
        self.recv_seq = self.recv_seq.wrapping_add(1);
        Ok(Some((seq, payload)))
    }

    /// Switches the outgoing direction to new keys, right after sending `SSH_MSG_NEWKEYS`.
    pub(crate) fn set_sealer(&mut self, sealer: PacketSealer, compression: Compression, reset_seq: bool) {
        self.sealer = sealer;
        self.compression.set_outgoing(compression);
        if reset_seq {
            self.send_seq = 0;
        }
    }

    /// Switches the incoming direction to new keys, right after receiving `SSH_MSG_NEWKEYS`.
    pub(crate) fn set_opener(&mut self, opener: PacketOpener, compression: Compression, reset_seq: bool) {
        self.opener = opener;
        self.compression.set_incoming(compression);
        if reset_seq {
            self.recv_seq = 0;
        }
    }

    /// The user is authenticated: delayed compression (`zlib@openssh.com`) starts.
    pub(crate) fn authenticated(&mut self) {
        self.compression.authenticated();
    }
}
