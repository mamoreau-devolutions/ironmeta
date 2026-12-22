//! Received bytes, taken from the front one message at a time.

use core::ops::Deref;

/// Bytes received and not consumed yet; it derefs to them.
///
/// Consuming a message does not move the ones after it. A SASL buffer can hold 10 MB of the smallest messages:
/// moving the rest down for each, as `Vec::drain` does, would take its receiver minutes.
#[derive(Debug, Default)]
pub struct ReceiveBuffer {
    bytes: Vec<u8>,
    /// Where the bytes not consumed start.
    start: usize,
}

impl ReceiveBuffer {
    /// Consumes `len` bytes from the front (every byte, when there are fewer).
    pub fn consume(&mut self, len: usize) {
        self.start = self.start.saturating_add(len);
        if self.start >= self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
    }

    /// The bytes not consumed, as a vector to add the next ones to. It moves them to the front: call it to receive
    /// more, not for each message.
    pub fn tail(&mut self) -> &mut Vec<u8> {
        self.bytes.drain(..self.start);
        self.start = 0;
        &mut self.bytes
    }
}

impl Deref for ReceiveBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes.get(self.start..).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consuming_moves_nothing() {
        let mut buffer = ReceiveBuffer::default();
        buffer.tail().extend_from_slice(b"onetwothree");
        let before = buffer.as_ptr();
        buffer.consume(3);
        assert_eq!(&*buffer, b"twothree");
        assert_eq!(buffer.as_ptr(), before.wrapping_add(3), "the rest was moved");
        buffer.consume(3);
        buffer.tail().extend_from_slice(b"four");
        assert_eq!(&*buffer, b"threefour");
        buffer.consume(100);
        assert!(buffer.is_empty());
        buffer.tail().push(1);
        assert_eq!(&*buffer, [1]);
    }
}
