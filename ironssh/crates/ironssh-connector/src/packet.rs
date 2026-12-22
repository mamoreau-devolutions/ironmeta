//! The binary packet layer: sequence numbers, framing and packet protection.

use std::collections::VecDeque;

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
    /// Packets sent and received with the current keys.
    sent: u64,
    received: u64,
}

/// Packets one key may protect either way before a key exchange is due, as in OpenSSH: `chacha20-poly1305`
/// takes the 32-bit sequence number for its nonce, which must not come round ([RFC 4344] section 3.1).
///
/// [RFC 4344]: https://www.rfc-editor.org/rfc/rfc4344#section-3.1
const MAX_PACKETS_PER_KEY: u64 = 1 << 31;

/// The most the messages held by a key exchange may take, each with an allowance for its own overhead. A peer that keeps
/// to the protocol gets nowhere near: the data of the channels waits elsewhere.
const MAX_DEFERRED: usize = 1 << 20;
const DEFERRED_OVERHEAD: usize = 64;

/// The messages that wait for the end of a key exchange.
#[derive(Default)]
pub(crate) struct Deferred {
    payloads: Vec<Vec<u8>>,
    size: usize,
}

impl Deferred {
    /// Fails when there are too many: a peer that goes on asking and never ends the key exchange would fill the memory
    /// with the answers.
    pub(crate) fn push(&mut self, payload: Vec<u8>) -> ConnectorResult<()> {
        self.size += payload.len() + DEFERRED_OVERHEAD;
        if self.size > MAX_DEFERRED {
            return Err(ConnectorError::protocol("too many messages wait for the key exchange"));
        }
        self.payloads.push(payload);
        Ok(())
    }

    pub(crate) fn len(&self) -> usize {
        self.payloads.len()
    }

    pub(crate) fn take(&mut self) -> Vec<Vec<u8>> {
        self.size = 0;
        core::mem::take(&mut self.payloads)
    }
}

impl PacketLayer {
    pub(crate) fn new() -> Self {
        Self {
            sealer: PacketSealer::none(),
            opener: PacketOpener::none(),
            compression: CompressionState::default(),
            send_seq: 0,
            recv_seq: 0,
            sent: 0,
            received: 0,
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
        self.sent += 1;
        output.extend_from_slice(&packet);
        Ok(())
    }

    /// The sequence number of the next packet to go out.
    pub(crate) fn next_send_seq(&self) -> u32 {
        self.send_seq
    }

    /// Takes one whole packet from the front of `input`, which then starts after it, returning its sequence number and
    /// payload, or `None` when `input` does not hold a whole packet yet.
    pub(crate) fn receive(&mut self, input: &mut &[u8]) -> ConnectorResult<Option<(u32, Vec<u8>)>> {
        let Some(first) = input.get(..4) else {
            return Ok(None);
        };
        let first: [u8; 4] = first.try_into().unwrap_or_else(|_| unreachable!("four bytes"));
        let framing = self.opener.framing();
        let packet_length = self.opener.packet_length(self.recv_seq, first);
        let wire_len = framing.wire_len_for(packet_length)?;
        let Some((wire, rest)) = input.split_at_checked(wire_len) else {
            return Ok(None);
        };
        *input = rest;
        let mut wire = wire.to_vec();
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
        self.received += 1;
        Ok(Some((seq, payload)))
    }

    /// Switches the outgoing direction to new keys, right after sending `SSH_MSG_NEWKEYS`.
    pub(crate) fn set_sealer(&mut self, sealer: PacketSealer, compression: Compression, reset_seq: bool) {
        self.sealer = sealer;
        self.sent = 0;
        self.compression.set_outgoing(compression);
        if reset_seq {
            self.send_seq = 0;
        }
    }

    /// Switches the incoming direction to new keys, right after receiving `SSH_MSG_NEWKEYS`.
    pub(crate) fn set_opener(&mut self, opener: PacketOpener, compression: Compression, reset_seq: bool) {
        self.opener = opener;
        self.received = 0;
        self.compression.set_incoming(compression);
        if reset_seq {
            self.recv_seq = 0;
        }
    }

    /// Whether the keys protected so many packets that they must be replaced.
    pub(crate) fn keys_worn(&self) -> bool {
        self.sent.max(self.received) >= MAX_PACKETS_PER_KEY
    }

    /// The user is authenticated: delayed compression (`zlib@openssh.com`) starts.
    pub(crate) fn authenticated(&mut self) {
        self.compression.authenticated();
    }
}

/// Takes the first `len` bytes of `queue`, or all of them. Collecting its `drain` would go byte by byte, which takes
/// longer than encrypting them.
pub(crate) fn take_front(queue: &mut VecDeque<u8>, len: usize) -> Vec<u8> {
    let len = len.min(queue.len());
    let mut taken = Vec::with_capacity(len);
    let (first, second) = queue.as_slices();
    taken.extend_from_slice(&first[..len.min(first.len())]);
    taken.extend_from_slice(&second[..len - taken.len()]);
    queue.drain(..len);
    taken
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_front_of_a_queue_that_wraps() {
        let mut queue: VecDeque<u8> = (0..16).collect();
        let capacity = queue.capacity();
        assert_eq!(take_front(&mut queue, 10), (0..10).collect::<Vec<_>>());
        queue.extend(16..u8::try_from(capacity).unwrap() + 5);
        assert!(!queue.as_slices().1.is_empty());
        let expected: Vec<u8> = queue.iter().copied().collect();
        let mut taken = take_front(&mut queue, expected.len() - 2);
        assert_eq!(queue.len(), 2);
        taken.extend(take_front(&mut queue, 100));
        assert_eq!(taken, expected);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_packet_leaves_what_follows_it() {
        let (mut sender, mut receiver) = (PacketLayer::new(), PacketLayer::new());
        let mut wire = Vec::new();
        sender.send(b"one", &mut wire).unwrap();
        sender.send(b"two", &mut wire).unwrap();
        let (mut rest, whole) = (&wire[..wire.len() - 1], wire.len());
        assert_eq!(receiver.receive(&mut rest).unwrap(), Some((0, b"one".to_vec())));
        let left = rest.len();
        assert_eq!(receiver.receive(&mut rest).unwrap(), None);
        assert_eq!(rest.len(), left);
        let mut rest = &wire[whole - 1 - left..];
        assert_eq!(receiver.receive(&mut rest).unwrap(), Some((1, b"two".to_vec())));
        assert!(rest.is_empty());
    }

    #[test]
    fn keys_wear_out() {
        let mut packets = PacketLayer::new();
        assert!(!packets.keys_worn());
        packets.sent = MAX_PACKETS_PER_KEY;
        assert!(packets.keys_worn());
        packets.set_sealer(PacketSealer::none(), Compression::None, false);
        assert!(!packets.keys_worn());
        packets.received = MAX_PACKETS_PER_KEY;
        assert!(packets.keys_worn());
    }
}
