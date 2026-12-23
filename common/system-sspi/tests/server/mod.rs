//! Windows' own server side, as the user of the process.

use core::ptr;

use windows_sys::Win32::Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows_sys::Win32::Security::Authentication::Identity::{
    ASC_REQ_ALLOCATE_MEMORY, ASC_REQ_CONFIDENTIALITY, ASC_REQ_INTEGRITY, ASC_REQ_REPLAY_DETECT,
    ASC_REQ_SEQUENCE_DETECT, ASC_REQ_USE_DCE_STYLE, AcceptSecurityContext, AcquireCredentialsHandleW, DecryptMessage,
    DeleteSecurityContext, EncryptMessage, FreeContextBuffer, FreeCredentialsHandle, MakeSignature,
    QueryContextAttributesW, SECBUFFER_DATA, SECBUFFER_READONLY_WITH_CHECKSUM, SECBUFFER_TOKEN, SECBUFFER_VERSION,
    SECPKG_ATTR_SESSION_KEY, SECPKG_CRED_INBOUND, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
    SecPkgContext_SessionKey, VerifySignature,
};
use windows_sys::Win32::Security::Credentials::SecHandle;

fn describe(buffers: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: u32::try_from(buffers.len()).unwrap(),
        pBuffers: buffers.as_mut_ptr(),
    }
}

fn buffer(ty: u32, bytes: &mut [u8]) -> SecBuffer {
    SecBuffer {
        cbBuffer: u32::try_from(bytes.len()).unwrap(),
        BufferType: ty,
        pvBuffer: bytes.as_mut_ptr().cast(),
    }
}

/// The server, as the user of the process.
pub(crate) struct Server {
    credentials: SecHandle,
    context: Option<SecHandle>,
    dce_style: bool,
}

impl Server {
    pub(crate) fn new(package: &str, dce_style: bool) -> Self {
        let package: Vec<u16> = package.encode_utf16().chain([0]).collect();
        let mut credentials = SecHandle::default();
        let mut expiry = 0;
        // SAFETY: a NUL-terminated package, and valid out pointers.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_INBOUND,
                ptr::null(),
                ptr::null(),
                None,
                ptr::null(),
                &mut credentials,
                &mut expiry,
            )
        };
        assert_eq!(status, SEC_E_OK, "{status:#x}");
        Self {
            credentials,
            context: None,
            dce_style,
        }
    }

    /// The answer, and whether the client is logged in; or the status.
    pub(crate) fn accept(&mut self, token: &[u8]) -> Result<(Vec<u8>, bool), i32> {
        let mut token = token.to_vec();
        let mut input = [buffer(SECBUFFER_TOKEN, &mut token)];
        let input = describe(&mut input);
        let mut output = [buffer(SECBUFFER_TOKEN, &mut [])];
        output[0].pvBuffer = ptr::null_mut();
        let mut output_desc = describe(&mut output);
        let mut handle = self.context.unwrap_or_default();
        let (mut attributes, mut expiry) = (0, 0);
        let mut flags = ASC_REQ_ALLOCATE_MEMORY
            | ASC_REQ_INTEGRITY
            | ASC_REQ_CONFIDENTIALITY
            | ASC_REQ_SEQUENCE_DETECT
            | ASC_REQ_REPLAY_DETECT;
        if self.dce_style {
            flags |= ASC_REQ_USE_DCE_STYLE;
        }
        // SAFETY: valid handles, and buffers alive for the call.
        let status = unsafe {
            AcceptSecurityContext(
                &self.credentials,
                self.context.as_ref().map_or(ptr::null(), ptr::from_ref),
                &input,
                flags,
                SECURITY_NATIVE_DREP,
                &mut handle,
                &mut output_desc,
                &mut attributes,
                &mut expiry,
            )
        };
        if status < 0 {
            return Err(status);
        }
        self.context = Some(handle);
        let answer = if output[0].pvBuffer.is_null() {
            Vec::new()
        } else {
            let len = usize::try_from(output[0].cbBuffer).unwrap();
            // SAFETY: SSPI allocated that many bytes.
            let answer = unsafe { core::slice::from_raw_parts(output[0].pvBuffer.cast::<u8>(), len) }.to_vec();
            // SAFETY: freed once.
            unsafe { FreeContextBuffer(output[0].pvBuffer) };
            answer
        };
        assert!(status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED, "{status:#x}");
        Ok((answer, status == SEC_E_OK))
    }

    pub(crate) fn session_key(&self) -> Vec<u8> {
        let mut key = SecPkgContext_SessionKey {
            SessionKeyLength: 0,
            SessionKey: ptr::null_mut(),
        };
        let context = self.context.unwrap();
        // SAFETY: the structure of this attribute.
        let status =
            unsafe { QueryContextAttributesW(&context, SECPKG_ATTR_SESSION_KEY, ptr::from_mut(&mut key).cast()) };
        assert_eq!(status, SEC_E_OK, "{status:#x}");
        let len = usize::try_from(key.SessionKeyLength).unwrap();
        // SAFETY: SSPI allocated that many bytes.
        let bytes = unsafe { core::slice::from_raw_parts(key.SessionKey, len) }.to_vec();
        // SAFETY: freed once.
        unsafe { FreeContextBuffer(key.SessionKey.cast()) };
        bytes
    }

    /// Verifies a message of a header and a body, and decrypts the body.
    pub(crate) fn receive(&self, header: &mut [u8], body: &mut [u8], token: &mut [u8], seal: bool) -> i32 {
        let context = self.context.unwrap();
        let mut buffers = [
            buffer(SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, header),
            buffer(SECBUFFER_DATA, body),
            buffer(SECBUFFER_TOKEN, token),
        ];
        let message = describe(&mut buffers);
        let mut qop = 0;
        if seal {
            // SAFETY: a valid context and buffers.
            unsafe { DecryptMessage(&context, &message, 0, &mut qop) }
        } else {
            // SAFETY: a valid context and buffers.
            unsafe { VerifySignature(&context, &message, 0, &mut qop) }
        }
    }

    pub(crate) fn send(&self, header: &mut [u8], body: &mut [u8], token: &mut [u8], seal: bool) {
        let context = self.context.unwrap();
        let mut buffers = [
            buffer(SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, header),
            buffer(SECBUFFER_DATA, body),
            buffer(SECBUFFER_TOKEN, token),
        ];
        let message = describe(&mut buffers);
        let status = if seal {
            // SAFETY: a valid context and buffers.
            unsafe { EncryptMessage(&context, 0, &message, 0) }
        } else {
            // SAFETY: a valid context and buffers.
            unsafe { MakeSignature(&context, 0, &message, 0) }
        };
        assert_eq!(status, SEC_E_OK, "{status:#x}");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(context) = self.context {
            // SAFETY: deleted once.
            unsafe { DeleteSecurityContext(&context) };
        }
        // SAFETY: freed once, after its context.
        unsafe { FreeCredentialsHandle(&self.credentials) };
    }
}
