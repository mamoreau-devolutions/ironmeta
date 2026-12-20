use crate::{DecodeError, DecodeResult};

/// A read cursor over a borrowed byte slice.
///
/// Every read is bounds-checked and returns [`DecodeError::not_enough_bytes`] when the input is
/// exhausted, which lets streaming decoders retry once more data is available. The BER readers are in
/// [`crate::ber`].
#[derive(Debug, Clone, Copy)]
pub struct ReadCursor<'a> {
    inner: &'a [u8],
    pos: usize,
}

impl<'a> ReadCursor<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { inner: bytes, pos: 0 }
    }

    /// Number of bytes left to read.
    pub const fn len(&self) -> usize {
        self.inner.len() - self.pos
    }

    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of bytes consumed so far.
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// The bytes left to read.
    pub fn remaining(&self) -> &'a [u8] {
        &self.inner[self.pos..]
    }

    /// The underlying slice, including consumed bytes.
    pub const fn inner(&self) -> &'a [u8] {
        self.inner
    }

    fn need(&self, n: usize) -> DecodeResult<()> {
        if self.len() < n {
            Err(DecodeError::not_enough_bytes("ReadCursor", self.len(), n))
        } else {
            Ok(())
        }
    }

    /// Reads exactly `n` bytes.
    pub fn read_slice(&mut self, n: usize) -> DecodeResult<&'a [u8]> {
        self.need(n)?;
        let slice = &self.inner[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    /// Reads a fixed-size array.
    pub fn read_array<const N: usize>(&mut self) -> DecodeResult<[u8; N]> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads all the bytes left.
    pub fn read_remaining(&mut self) -> &'a [u8] {
        let rest = self.remaining();
        self.pos = self.inner.len();
        rest
    }

    /// Skips `n` bytes.
    pub fn advance(&mut self, n: usize) -> DecodeResult<()> {
        self.need(n)?;
        self.pos += n;
        Ok(())
    }

    /// Returns the next byte without consuming it.
    pub fn peek_u8(&self) -> DecodeResult<u8> {
        self.need(1)?;
        Ok(self.inner[self.pos])
    }

    /// Splits off a sub-cursor over the next `n` bytes and advances past them.
    pub fn split(&mut self, n: usize) -> DecodeResult<ReadCursor<'a>> {
        Ok(ReadCursor::new(self.read_slice(n)?))
    }

    pub fn read_u8(&mut self) -> DecodeResult<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    /// Reads a big-endian `u16`.
    pub fn read_u16_be(&mut self) -> DecodeResult<u16> {
        Ok(u16::from_be_bytes(self.read_array()?))
    }

    /// Reads a big-endian `u32`.
    pub fn read_u32_be(&mut self) -> DecodeResult<u32> {
        Ok(u32::from_be_bytes(self.read_array()?))
    }
}

/// A growable write buffer. The BER writers are in [`crate::ber`].
#[derive(Debug, Default, Clone)]
pub struct WriteBuf {
    pub(crate) inner: Vec<u8>,
}

impl WriteBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Vec::with_capacity(capacity),
        }
    }

    pub fn from_vec(inner: Vec<u8>) -> Self {
        Self { inner }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.inner
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }

    pub fn write_slice(&mut self, bytes: &[u8]) {
        self.inner.extend_from_slice(bytes);
    }

    pub fn write_u8(&mut self, value: u8) {
        self.inner.push(value);
    }

    /// Writes a big-endian `u16`.
    pub fn write_u16_be(&mut self, value: u16) {
        self.inner.extend_from_slice(&value.to_be_bytes());
    }

    /// Writes a big-endian `u32`.
    pub fn write_u32_be(&mut self, value: u32) {
        self.inner.extend_from_slice(&value.to_be_bytes());
    }
}

impl From<WriteBuf> for Vec<u8> {
    fn from(buf: WriteBuf) -> Self {
        buf.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_write_roundtrip() {
        let mut buf = WriteBuf::new();
        buf.write_u8(1);
        buf.write_u16_be(0x0203);
        buf.write_u32_be(0x0405_0607);
        buf.write_slice(&[8, 9]);
        let bytes = buf.into_inner();
        assert_eq!(bytes, [1, 2, 3, 4, 5, 6, 7, 8, 9]);

        let mut cursor = ReadCursor::new(&bytes);
        assert_eq!(cursor.read_u8().unwrap(), 1);
        assert_eq!(cursor.read_u16_be().unwrap(), 0x0203);
        assert_eq!(cursor.read_u32_be().unwrap(), 0x0405_0607);
        assert_eq!(cursor.peek_u8().unwrap(), 8);
        let mut sub = cursor.split(1).unwrap();
        assert_eq!(sub.read_remaining(), &[8]);
        assert_eq!(cursor.read_remaining(), &[9]);
        assert!(cursor.is_empty());
        assert!(cursor.read_u8().unwrap_err().is_incomplete());
    }
}
