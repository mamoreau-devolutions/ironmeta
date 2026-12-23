use core::ptr;

use windows_sys::Win32::Security::Authentication::Identity::{
    FreeContextBuffer, SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_DATA, SECBUFFER_PADDING, SECBUFFER_READONLY,
    SECBUFFER_READONLY_WITH_CHECKSUM, SECBUFFER_TOKEN, SECBUFFER_VERSION, SecBuffer, SecBufferDesc,
};

use crate::Error;

/// A part of a message to protect, in the order that the protocol has them.
#[derive(Debug)]
pub enum Buffer<'a> {
    /// Signed, and encrypted by [`Context::encrypt`](crate::Context::encrypt).
    Data(&'a mut [u8]),
    /// Not encrypted. Whether it is signed is up to the package: NTLM does it, Kerberos does not.
    ReadOnly(&'a mut [u8]),
    /// Signed, and not encrypted.
    ReadOnlyWithChecksum(&'a mut [u8]),
    /// The signature.
    Token(&'a mut [u8]),
    /// What the package adds to the data to fill its blocks.
    Padding(&'a mut [u8]),
}

impl Buffer<'_> {
    fn raw(&mut self) -> Result<SecBuffer, Error> {
        let (ty, bytes) = match self {
            Self::Data(bytes) => (SECBUFFER_DATA, bytes),
            Self::ReadOnly(bytes) => (SECBUFFER_DATA | SECBUFFER_READONLY, bytes),
            Self::ReadOnlyWithChecksum(bytes) => (SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, bytes),
            Self::Token(bytes) => (SECBUFFER_TOKEN, bytes),
            Self::Padding(bytes) => (SECBUFFER_PADDING, bytes),
        };
        raw(ty, bytes)
    }
}

/// How much of its buffers a protected message takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lengths {
    pub token: usize,
    pub padding: usize,
}

impl Lengths {
    pub(crate) fn of(buffers: &[SecBuffer]) -> Self {
        let length = |ty| {
            buffers
                .iter()
                .find(|buffer| buffer.BufferType == ty)
                .map_or(0, |buffer| to_usize(buffer.cbBuffer))
        };
        Self {
            token: length(SECBUFFER_TOKEN),
            padding: length(SECBUFFER_PADDING),
        }
    }
}

/// The buffers as Windows takes them, valid as long as `buffers` are borrowed.
pub(crate) fn raw_buffers(buffers: &mut [Buffer<'_>]) -> Result<Vec<SecBuffer>, Error> {
    buffers.iter_mut().map(Buffer::raw).collect()
}

pub(crate) fn raw(ty: u32, bytes: &mut [u8]) -> Result<SecBuffer, Error> {
    Ok(SecBuffer {
        cbBuffer: to_u32(bytes.len())?,
        BufferType: ty,
        pvBuffer: bytes.as_mut_ptr().cast(),
    })
}

pub(crate) const fn empty(ty: u32) -> SecBuffer {
    SecBuffer {
        cbBuffer: 0,
        BufferType: ty,
        pvBuffer: ptr::null_mut(),
    }
}

/// What the client gives to one step: copies, as SSPI takes mutable pointers.
pub(crate) struct Input {
    token: Option<Vec<u8>>,
    bindings: Option<Vec<u8>>,
}

impl Input {
    pub(crate) fn new(token: Option<&[u8]>, bindings: Option<&[u8]>) -> Self {
        Self {
            token: token.map(<[u8]>::to_vec),
            bindings: bindings.map(<[u8]>::to_vec),
        }
    }

    pub(crate) fn raw(&mut self) -> Result<Vec<SecBuffer>, Error> {
        let mut buffers = Vec::with_capacity(2);
        if let Some(token) = &mut self.token {
            buffers.push(raw(SECBUFFER_TOKEN, token)?);
        }
        if let Some(bindings) = &mut self.bindings {
            buffers.push(raw(SECBUFFER_CHANNEL_BINDINGS, bindings)?);
        }
        Ok(buffers)
    }
}

pub(crate) fn describe(buffers: &mut [SecBuffer]) -> Result<SecBufferDesc, Error> {
    Ok(SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: to_u32(buffers.len())?,
        pBuffers: buffers.as_mut_ptr(),
    })
}

/// A buffer that SSPI allocates, freed when dropped.
pub(crate) struct Allocated(pub(crate) SecBuffer);

impl Allocated {
    pub(crate) fn to_vec(&self) -> Vec<u8> {
        if self.0.pvBuffer.is_null() {
            return Vec::new();
        }
        // SAFETY: SSPI allocated `cbBuffer` bytes at `pvBuffer`, which are freed with `self` only.
        unsafe { core::slice::from_raw_parts(self.0.pvBuffer.cast::<u8>(), to_usize(self.0.cbBuffer)) }.to_vec()
    }
}

impl Drop for Allocated {
    fn drop(&mut self) {
        if !self.0.pvBuffer.is_null() {
            // SAFETY: SSPI allocated the buffer, which is freed once.
            let _ = unsafe { FreeContextBuffer(self.0.pvBuffer) };
        }
    }
}

pub(crate) fn to_u32(len: usize) -> Result<u32, Error> {
    u32::try_from(len).map_err(|_| Error::TooLarge)
}

/// Of a length: Windows has no 16-bit systems.
pub(crate) fn to_usize(len: u32) -> usize {
    usize::try_from(len).unwrap_or(usize::MAX)
}
