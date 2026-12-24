use crate::{DecodeError, DecodeResult, EncodeError, EncodeResult, Mpint, NameList, Size};

/// A read cursor over a borrowed byte slice.
///
/// SSH integers are big-endian (network byte order, [RFC 4251] section 5), so the integer readers are
/// big-endian. Every read is bounds-checked and returns [`DecodeError::not_enough_bytes`] when the input is
/// exhausted.
///
/// [RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251#section-5
#[derive(Clone, Copy)]
pub struct ReadCursor<'a> {
    inner: &'a [u8],
    pos: usize,
}

impl core::fmt::Debug for ReadCursor<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReadCursor")
            .field("inner", &Size(self.inner))
            .field("pos", &self.pos)
            .finish()
    }
}

impl<'a> ReadCursor<'a> {
    const CTX: &'static str = "ReadCursor";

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
            Err(DecodeError::not_enough_bytes(Self::CTX, self.len(), n))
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

    /// Reads a `byte`.
    pub fn read_u8(&mut self) -> DecodeResult<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    /// Reads a `boolean`: every non-zero value is `true` ([RFC 4251] section 5).
    ///
    /// [RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251#section-5
    pub fn read_bool(&mut self) -> DecodeResult<bool> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads a big-endian `uint32`.
    pub fn read_u32(&mut self) -> DecodeResult<u32> {
        Ok(u32::from_be_bytes(self.read_array()?))
    }

    /// Reads a big-endian `uint64`.
    pub fn read_u64(&mut self) -> DecodeResult<u64> {
        Ok(u64::from_be_bytes(self.read_array()?))
    }

    /// Reads a `string`: a `uint32` length followed by that many arbitrary bytes.
    pub fn read_string(&mut self) -> DecodeResult<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_slice(len)
    }

    /// Reads a `string` holding UTF-8 text ([RFC 4251] section 5, ISO-10646 UTF-8).
    ///
    /// [RFC 4251]: https://www.rfc-editor.org/rfc/rfc4251#section-5
    pub fn read_utf8(&mut self) -> DecodeResult<&'a str> {
        let bytes = self.read_string()?;
        core::str::from_utf8(bytes).map_err(|e| DecodeError::invalid_field(Self::CTX, "string", e.to_string()))
    }

    /// Reads a `name-list`.
    pub fn read_name_list(&mut self) -> DecodeResult<NameList> {
        NameList::parse(self.read_string()?)
    }

    /// Reads an `mpint`, rejecting non-minimal encodings.
    pub fn read_mpint(&mut self) -> DecodeResult<Mpint> {
        Mpint::parse(self.read_string()?)
    }
}

/// A growable write buffer with the SSH (big-endian) encoders.
#[derive(Default, Clone)]
pub struct WriteBuf {
    inner: Vec<u8>,
}

impl core::fmt::Debug for WriteBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("WriteBuf").field(&Size(&self.inner)).finish()
    }
}

impl WriteBuf {
    const CTX: &'static str = "WriteBuf";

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

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.inner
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

    /// Writes a `byte`.
    pub fn write_u8(&mut self, value: u8) {
        self.inner.push(value);
    }

    /// Writes a `boolean` as 0 or 1.
    pub fn write_bool(&mut self, value: bool) {
        self.inner.push(u8::from(value));
    }

    /// Writes a big-endian `uint32`.
    pub fn write_u32(&mut self, value: u32) {
        self.inner.extend_from_slice(&value.to_be_bytes());
    }

    /// Writes a big-endian `uint64`.
    pub fn write_u64(&mut self, value: u64) {
        self.inner.extend_from_slice(&value.to_be_bytes());
    }

    /// Writes a `string`: a `uint32` length followed by `bytes`.
    pub fn write_string(&mut self, bytes: &[u8]) -> EncodeResult<()> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| EncodeError::invalid_field(Self::CTX, "string", "longer than 4 GiB"))?;
        self.write_u32(len);
        self.write_slice(bytes);
        Ok(())
    }

    /// Writes a `string` holding UTF-8 text.
    pub fn write_utf8(&mut self, text: &str) -> EncodeResult<()> {
        self.write_string(text.as_bytes())
    }

    /// Writes a `name-list`, checking that every name is valid.
    pub fn write_name_list(&mut self, list: &NameList) -> EncodeResult<()> {
        list.validate()?;
        let start = self.len();
        self.write_u32(0);
        for (i, name) in list.iter().enumerate() {
            if i > 0 {
                self.write_u8(b',');
            }
            self.write_slice(name.as_bytes());
        }
        let len = u32::try_from(self.len() - start - 4)
            .map_err(|_| EncodeError::invalid_field(Self::CTX, "name-list", "longer than 4 GiB"))?;
        self.patch_u32(start, len);
        Ok(())
    }

    /// Writes an `mpint`.
    pub fn write_mpint(&mut self, value: &Mpint) -> EncodeResult<()> {
        self.write_string(value.as_twos_complement())
    }

    /// Writes `count` zero bytes.
    pub fn write_zeroes(&mut self, count: usize) {
        self.inner.resize(self.inner.len() + count, 0);
    }

    /// Overwrites a big-endian `u32` at `offset`.
    pub fn patch_u32(&mut self, offset: usize, value: u32) {
        self.inner[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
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
    fn integers_are_big_endian() {
        let mut buf = WriteBuf::new();
        buf.write_u8(1);
        buf.write_bool(true);
        buf.write_bool(false);
        buf.write_u32(0x2938_2938);
        buf.write_u64(0x0102_0304_0506_0708);
        let bytes = buf.into_inner();
        assert_eq!(bytes, [1, 1, 0, 0x29, 0x38, 0x29, 0x38, 1, 2, 3, 4, 5, 6, 7, 8]);

        let mut cursor = ReadCursor::new(&bytes);
        assert_eq!(cursor.read_u8().unwrap(), 1);
        assert!(cursor.read_bool().unwrap());
        assert!(!cursor.read_bool().unwrap());
        assert_eq!(cursor.read_u32().unwrap(), 0x2938_2938);
        assert_eq!(cursor.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert!(cursor.is_empty());
        assert!(cursor.read_u8().unwrap_err().is_incomplete());
    }

    #[test]
    fn rfc4251_uint32_vector() {
        let mut buf = WriteBuf::new();
        buf.write_u32(699_921_578);
        assert_eq!(buf.as_slice(), [0x29, 0xb7, 0xf4, 0xaa]);
    }

    #[test]
    fn boolean_non_zero_is_true() {
        assert!(ReadCursor::new(&[0x7f]).read_bool().unwrap());
    }

    #[test]
    fn strings() {
        let mut buf = WriteBuf::new();
        buf.write_utf8("testing").unwrap();
        buf.write_string(&[]).unwrap();
        // RFC 4251 section 5: "testing" is 00 00 00 07 t e s t i n g.
        assert_eq!(buf.as_slice(), b"\x00\x00\x00\x07testing\x00\x00\x00\x00");

        let mut cursor = ReadCursor::new(buf.as_slice());
        assert_eq!(cursor.read_utf8().unwrap(), "testing");
        assert_eq!(cursor.read_string().unwrap(), b"");
        assert!(cursor.is_empty());
    }

    #[test]
    fn truncated_string() {
        let err = ReadCursor::new(b"\x00\x00\x00\x05abc").read_string().unwrap_err();
        assert!(err.is_incomplete());
    }

    #[test]
    fn invalid_utf8() {
        let err = ReadCursor::new(b"\x00\x00\x00\x01\xff").read_utf8().unwrap_err();
        assert!(!err.is_incomplete());
    }

    #[test]
    fn read_remaining() {
        let mut cursor = ReadCursor::new(&[1, 2, 3]);
        cursor.advance(1).unwrap();
        assert_eq!(cursor.read_remaining(), [2, 3]);
        assert!(cursor.is_empty());
    }
}
