//! The Windows SSPI library (`secur32.dll`) as an SSPI backend.
//!
//! Unlike `sspi-rs`, it can log in as the current user (no user name and password), and it uses the system's
//! Kerberos ticket cache, KDC discovery and policies.
//!
//! It produces SPNEGO tokens with the `Negotiate` package (`GSS-SPNEGO`), GSS-API Kerberos tokens with
//! `Kerberos` (`GSSAPI`) and raw NTLM messages with `NTLM` (Sicily), and protects the messages after the bind with
//! `EncryptMessage` and `DecryptMessage`.
//!
//! Credentials handles are shared by all the contexts of one identity, which for the current user is the logon session
//! of the thread, as a process may impersonate several users: acquiring explicit credentials for a user
//! while another context of that user is between rounds makes that context fail with `SEC_E_INVALID_TOKEN`.

#![expect(unsafe_code, reason = "calls into secur32.dll")]

use core::ptr;
use std::collections::HashMap;
use std::hash::RandomState;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_NO_TOKEN, GetLastError, HANDLE, SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED,
    SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, CompleteAuthToken, DecryptMessage, DeleteSecurityContext, EncryptMessage,
    FreeContextBuffer, FreeCredentialsHandle, ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY, ISC_REQ_INTEGRITY,
    ISC_REQ_MUTUAL_AUTH, ISC_REQ_NO_INTEGRITY, ISC_REQ_REPLAY_DETECT, ISC_REQ_SEQUENCE_DETECT,
    InitializeSecurityContextW, QueryContextAttributesW, SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_DATA, SECBUFFER_PADDING,
    SECBUFFER_STREAM, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_SIZES, SECPKG_CRED_OUTBOUND,
    SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc, SecPkgContext_Sizes,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics,
};
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};

use crate::config::Credentials;
use crate::{ConnectorError, ConnectorResult, CurrentLogon};

/// A client security context of the Windows SSPI library.
pub(crate) struct SystemContext {
    credentials: SharedCredentials,
    context: Option<SecHandle>,
    target: Vec<u16>,
    flags: u32,
    /// `SEC_CHANNEL_BINDINGS` for every `InitializeSecurityContextW` round.
    channel_bindings: Option<Vec<u8>>,
}

impl SystemContext {
    /// A context of `package` (`Negotiate`, `Kerberos` or `NTLM`) for `target`. With `protect`, it negotiates
    /// integrity and confidentiality.
    pub(crate) fn new(
        credentials: &Credentials,
        package: &str,
        target: &str,
        protect: bool,
        channel_bindings: Option<Vec<u8>>,
    ) -> ConnectorResult<Self> {
        let mut flags = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH;
        if protect {
            flags |= ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT;
        } else {
            // NTLM signs by default, and Active Directory refuses a context with integrity on a TLS connection
            // ("Cannot bind using sign/seal on a connection on which TLS or SSL is in effect").
            flags |= ISC_REQ_NO_INTEGRITY;
        }
        Ok(Self {
            credentials: SharedCredentials::acquire(credentials, package)?,
            context: None,
            target: wide(target),
            flags,
            channel_bindings,
        })
    }

    /// Runs one `InitializeSecurityContextW` round, returning the token to send and whether the context is
    /// complete.
    pub(crate) fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<(Vec<u8>, bool)> {
        // SSPI takes mutable pointers to input buffers but does not write to them; copies keep this sound.
        let mut token = server_token.map(<[u8]>::to_vec);

        let mut bindings = self.channel_bindings.clone();
        let mut input_buffers = Vec::with_capacity(2);
        if let Some(token) = token.as_mut() {
            input_buffers.push(SecBuffer {
                cbBuffer: len_u32(token.len())?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: token.as_mut_ptr().cast(),
            });
        }
        if let Some(bindings) = bindings.as_mut() {
            input_buffers.push(SecBuffer {
                cbBuffer: len_u32(bindings.len())?,
                BufferType: SECBUFFER_CHANNEL_BINDINGS,
                pvBuffer: bindings.as_mut_ptr().cast(),
            });
        }
        let input = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: len_u32(input_buffers.len())?,
            pBuffers: input_buffers.as_mut_ptr(),
        };

        let mut output_buffer = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        };
        let mut output = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output_buffer,
        };

        let mut new_context = self.context.unwrap_or_default();
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        let context_ptr = match &self.context {
            Some(context) => ptr::from_ref(context),
            None => ptr::null(),
        };
        // SAFETY: the handles come from earlier SSPI calls, `target` is NUL-terminated, the input buffers point
        // to vectors alive for the call, and SSPI allocates the output token (ISC_REQ_ALLOCATE_MEMORY).
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credentials.handle,
                context_ptr,
                self.target.as_ptr(),
                self.flags,
                0,
                SECURITY_NATIVE_DREP,
                if input_buffers.is_empty() { ptr::null() } else { &input },
                0,
                &mut new_context,
                &mut output,
                &mut attributes,
                &mut expiry,
            )
        };

        if status < 0 {
            drop(take_output(&mut output_buffer));
            tracing::debug!(
                status = format_args!("0x{status:08X}"),
                first_round = self.context.is_none(),
                server_token = ?server_token.map(|t| (t.len(), t.get(..16).unwrap_or(t).to_vec())),
                "InitializeSecurityContextW failed"
            );
            return Err(ConnectorError::SystemSspi {
                function: "InitializeSecurityContextW",
                status,
            });
        }
        self.context = Some(new_context);

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            // SAFETY: the context was just initialized and `output` still describes the SSPI-allocated token.
            let completed = unsafe { CompleteAuthToken(&new_context, &output) };
            if let Err(error) = check("CompleteAuthToken", completed) {
                drop(take_output(&mut output_buffer));
                return Err(error);
            }
        }
        let out_token = take_output(&mut output_buffer);

        let complete = match status {
            SEC_E_OK | SEC_I_COMPLETE_NEEDED => true,
            SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => false,
            other => {
                return Err(ConnectorError::protocol(format!(
                    "unexpected SSPI status 0x{other:08X}"
                )));
            }
        };
        Ok((out_token, complete))
    }

    fn handle(&self) -> ConnectorResult<&SecHandle> {
        self.context
            .as_ref()
            .ok_or(ConnectorError::InvalidState("no security context"))
    }

    /// Signs and encrypts `plaintext` (`EncryptMessage`): the security trailer, the encrypted data and the
    /// padding, the token of a SASL buffer.
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> ConnectorResult<Vec<u8>> {
        let context = *self.handle()?;
        let mut sizes = SecPkgContext_Sizes {
            cbMaxToken: 0,
            cbMaxSignature: 0,
            cbBlockSize: 0,
            cbSecurityTrailer: 0,
        };
        // SAFETY: the context handle is valid and `sizes` is the structure this attribute fills.
        let status = unsafe { QueryContextAttributesW(&context, SECPKG_ATTR_SIZES, ptr::from_mut(&mut sizes).cast()) };
        check("QueryContextAttributesW", status)?;
        let mut trailer = vec![0u8; usize::try_from(sizes.cbSecurityTrailer).unwrap_or(0)];
        let mut data = plaintext.to_vec();
        let mut padding = vec![0u8; usize::try_from(sizes.cbBlockSize).unwrap_or(0)];
        let mut buffers = [
            SecBuffer {
                cbBuffer: len_u32(trailer.len())?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: trailer.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: len_u32(data.len())?,
                BufferType: SECBUFFER_DATA,
                pvBuffer: data.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: len_u32(padding.len())?,
                BufferType: SECBUFFER_PADDING,
                pvBuffer: padding.as_mut_ptr().cast(),
            },
        ];
        let message = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 3,
            pBuffers: buffers.as_mut_ptr(),
        };
        // SAFETY: the buffers point to vectors alive for the call, of the lengths given; SSPI encrypts in place
        // and only shortens the lengths.
        let status = unsafe { EncryptMessage(&context, 0, &message, 0) };
        check("EncryptMessage", status)?;
        let [trailer_len, data_len, padding_len] = buffers.map(|b| usize::try_from(b.cbBuffer).unwrap_or(0));
        let mut token = Vec::with_capacity(trailer_len + data_len + padding_len);
        token.extend_from_slice(trailer.get(..trailer_len).unwrap_or(&trailer));
        token.extend_from_slice(data.get(..data_len).unwrap_or(&data));
        token.extend_from_slice(padding.get(..padding_len).unwrap_or(&padding));
        Ok(token)
    }

    /// Verifies and decrypts the token of a SASL buffer (`DecryptMessage`).
    pub(crate) fn unseal(&mut self, token: &[u8]) -> ConnectorResult<Vec<u8>> {
        let context = *self.handle()?;
        let mut stream = token.to_vec();
        let mut buffers = [
            SecBuffer {
                cbBuffer: len_u32(stream.len())?,
                BufferType: SECBUFFER_STREAM,
                pvBuffer: stream.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_DATA,
                pvBuffer: ptr::null_mut(),
            },
        ];
        let message = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 2,
            pBuffers: buffers.as_mut_ptr(),
        };
        let mut qop = 0u32;
        // SAFETY: the stream buffer points to a vector alive for the call; SSPI decrypts in place and points the
        // data buffer into it.
        let status = unsafe { DecryptMessage(&context, &message, 0, &mut qop) };
        check("DecryptMessage", status)?;
        let [_, data] = buffers;
        if data.pvBuffer.is_null() {
            return Ok(Vec::new());
        }
        let start = (data.pvBuffer.cast::<u8>() as usize).wrapping_sub(stream.as_ptr() as usize);
        let len = usize::try_from(data.cbBuffer).unwrap_or(0);
        stream
            .get(start..start.saturating_add(len))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| ConnectorError::protocol("DecryptMessage returned data outside the token"))
    }
}

impl Drop for SystemContext {
    fn drop(&mut self) {
        if let Some(context) = self.context.take() {
            // SAFETY: the context handle came from InitializeSecurityContextW and is deleted once.
            let _ = unsafe { DeleteSecurityContext(&context) };
        }
        // The shared credentials are released when `self.credentials` drops, after the context.
    }
}

/// The token that a thread impersonates a user with; none when it runs as the process does.
#[derive(Clone)]
pub(crate) struct ThreadToken(Option<Arc<OwnedHandle>>);

impl ThreadToken {
    /// That of the calling thread.
    fn current() -> ConnectorResult<Self> {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: no arguments; a pseudo handle, which needs no closing.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: `handle` is valid for the call. The process opens the token (1), as the impersonated user may not be
        // allowed to.
        if unsafe { OpenThreadToken(thread, TOKEN_QUERY | TOKEN_IMPERSONATE, 1, &mut handle) } != 0 {
            // SAFETY: the call succeeded: the handle is open, and nobody else has it.
            return Ok(Self(Some(Arc::new(unsafe { OwnedHandle::from_raw_handle(handle) }))));
        }
        // SAFETY: no pointers.
        if unsafe { GetLastError() } == ERROR_NO_TOKEN {
            Ok(Self(None))
        } else {
            Err(last_error("OpenThreadToken"))
        }
    }

    /// Makes the calling thread run as this user.
    fn set(&self) -> ConnectorResult<()> {
        let handle = self.0.as_ref().map_or(ptr::null_mut(), |token| token.as_raw_handle());
        // SAFETY: a null thread is the calling one, and a null token ends its impersonation; the handle is open.
        if unsafe { SetThreadToken(ptr::null(), handle) } == 0 {
            return Err(last_error("SetThreadToken"));
        }
        Ok(())
    }
}

fn last_error(function: &'static str) -> ConnectorError {
    ConnectorError::config(format!("{function}: {}", std::io::Error::last_os_error()))
}

/// The logon session of the calling thread's user, or of the process when the thread does not impersonate anyone.
pub(crate) fn current_logon() -> ConnectorResult<CurrentLogon> {
    let thread_token = ThreadToken::current()?;
    let token = match &thread_token.0 {
        Some(token) => Arc::clone(token),
        None => {
            let mut handle: HANDLE = ptr::null_mut();
            // SAFETY: no arguments; a pseudo handle, which needs no closing.
            let process = unsafe { GetCurrentProcess() };
            // SAFETY: `handle` is valid for the call.
            if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) } == 0 {
                return Err(last_error("OpenProcessToken"));
            }
            // SAFETY: the call succeeded: the handle is open, and nobody else has it.
            Arc::new(unsafe { OwnedHandle::from_raw_handle(handle) })
        }
    };

    let mut statistics = TOKEN_STATISTICS::default();
    let mut len = 0u32;
    // SAFETY: the buffer is a TOKEN_STATISTICS, as large as the size says.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenStatistics,
            ptr::from_mut(&mut statistics).cast(),
            len_u32(size_of::<TOKEN_STATISTICS>())?,
            &mut len,
        )
    };
    if read == 0 {
        return Err(last_error("GetTokenInformation"));
    }
    let id = statistics.AuthenticationId;
    Ok(CurrentLogon {
        id: u64::from(id.HighPart.cast_unsigned()) << 32 | u64::from(id.LowPart),
        token: thread_token,
    })
}

/// Runs `f` as the user of `logon`, on the calling thread.
fn run_as<T>(logon: &CurrentLogon, f: impl FnOnce() -> T) -> ConnectorResult<T> {
    struct Restore(ThreadToken);
    impl Drop for Restore {
        fn drop(&mut self) {
            if self.0.set().is_err() {
                // The thread would go on as somebody else.
                std::process::abort();
            }
        }
    }

    let current = current_logon()?;
    if current == *logon {
        return Ok(f());
    }
    logon.token.set()?;
    let _restore = Restore(current.token);
    Ok(f())
}

/// Package and identity a credentials handle was acquired for. A keyed hash of the password is part of it, so
/// that a changed password gets new credentials without keeping the password in the table.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CredentialsKey {
    package: Vec<u16>,
    user: Vec<u16>,
    domain: Vec<u16>,
    password_hash: u64,
    /// The logon session for the current user's credentials: another thread may run as another user.
    logon: Option<u64>,
}

struct CredentialsEntry {
    handle: SecHandle,
    users: usize,
}

static CREDENTIALS: Mutex<Option<HashMap<CredentialsKey, CredentialsEntry>>> = Mutex::new(None);

/// A reference to a process-wide credentials handle shared by the contexts of one identity.
struct SharedCredentials {
    key: CredentialsKey,
    handle: SecHandle,
}

impl SharedCredentials {
    fn acquire(credentials: &Credentials, package: &str) -> ConnectorResult<Self> {
        let package = wide(package);
        let explicit = !credentials.username.is_empty();
        // `DOMAIN\user` is split; `user@REALM` is passed whole as the user name, which SSPI accepts.
        let (domain, user) = match credentials.username.split_once('\\') {
            Some((domain, user)) => (domain, user),
            None => (
                credentials.domain.as_deref().unwrap_or(""),
                credentials.username.as_str(),
            ),
        };
        let logon = match &credentials.logon {
            _ if explicit => None,
            Some(logon) => Some(logon.clone()),
            None => Some(current_logon()?),
        };
        let key = CredentialsKey {
            package,
            user: wide_no_nul(user),
            domain: wide_no_nul(domain),
            password_hash: if explicit {
                password_hash(&credentials.password)
            } else {
                0
            },
            logon: logon.as_ref().map(|logon| logon.id),
        };

        let mut table = CREDENTIALS.lock().unwrap_or_else(PoisonError::into_inner);
        let table = table.get_or_insert_with(HashMap::new);
        if let Some(entry) = table.get_mut(&key) {
            entry.users += 1;
            return Ok(Self {
                handle: entry.handle,
                key,
            });
        }

        let acquire = || acquire_credentials_handle(&key, &credentials.password);
        let handle = match &logon {
            Some(logon) => run_as(logon, acquire)??,
            None => acquire()?,
        };
        table.insert(key.clone(), CredentialsEntry { handle, users: 1 });
        Ok(Self { key, handle })
    }
}

impl Drop for SharedCredentials {
    fn drop(&mut self) {
        let mut table = CREDENTIALS.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(table) = table.as_mut() else { return };
        let Some(entry) = table.get_mut(&self.key) else { return };
        entry.users -= 1;
        if entry.users == 0 {
            table.remove(&self.key);
            // SAFETY: the handle came from AcquireCredentialsHandleW and no context uses it anymore.
            let _ = unsafe { FreeCredentialsHandle(&self.handle) };
        }
    }
}

fn password_hash(password: &str) -> u64 {
    use std::hash::BuildHasher as _;
    static KEYS: OnceLock<RandomState> = OnceLock::new();
    KEYS.get_or_init(RandomState::new).hash_one(password)
}

fn acquire_credentials_handle(key: &CredentialsKey, password: &str) -> ConnectorResult<SecHandle> {
    // SSPI takes mutable pointers to the identity strings but copies them; these copies keep that sound.
    let mut user = key.user.clone();
    let mut domain = key.domain.clone();
    let explicit = key.logon.is_none();
    let mut password = if explicit { wide_no_nul(password) } else { Vec::new() };
    let identity = SEC_WINNT_AUTH_IDENTITY_W {
        User: user.as_mut_ptr(),
        UserLength: len_u32(user.len())?,
        Domain: domain.as_mut_ptr(),
        DomainLength: len_u32(domain.len())?,
        Password: password.as_mut_ptr(),
        PasswordLength: len_u32(password.len())?,
        Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
    };
    let auth_data = if explicit {
        ptr::from_ref(&identity).cast()
    } else {
        ptr::null()
    };

    let mut handle = SecHandle::default();
    let mut expiry = 0i64;
    // SAFETY: `package` is NUL-terminated, `auth_data` is null or points to `identity`, whose strings outlive the
    // call, and the out pointers are valid.
    let status = unsafe {
        AcquireCredentialsHandleW(
            ptr::null(),
            key.package.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            ptr::null(),
            auth_data,
            None,
            ptr::null(),
            &mut handle,
            &mut expiry,
        )
    };
    password.fill(0);
    check("AcquireCredentialsHandleW", status)?;
    Ok(handle)
}

/// Copies and frees an SSPI-allocated output buffer.
fn take_output(buffer: &mut SecBuffer) -> Vec<u8> {
    if buffer.pvBuffer.is_null() {
        return Vec::new();
    }
    let len = usize::try_from(buffer.cbBuffer).unwrap_or(0);
    // SAFETY: SSPI allocated `cbBuffer` bytes at `pvBuffer`.
    let token = unsafe { core::slice::from_raw_parts(buffer.pvBuffer.cast::<u8>(), len) }.to_vec();
    // SAFETY: the buffer was allocated by SSPI (ISC_REQ_ALLOCATE_MEMORY) and is freed once.
    let _ = unsafe { FreeContextBuffer(buffer.pvBuffer) };
    buffer.pvBuffer = ptr::null_mut();
    token
}

fn check(function: &'static str, status: i32) -> ConnectorResult<()> {
    if status == SEC_E_OK {
        Ok(())
    } else {
        Err(ConnectorError::SystemSspi { function, status })
    }
}

fn len_u32(len: usize) -> ConnectorResult<u32> {
    u32::try_from(len).map_err(|_| ConnectorError::config("SSPI buffer too large"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn wide_no_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};

    use super::*;

    fn context(credentials: &Credentials) -> ConnectorResult<SystemContext> {
        SystemContext::new(credentials, "NTLM", "ldap/dc.example.com", false, None)
    }

    /// Runs `f` as the anonymous user, whom any process may impersonate.
    fn as_anonymous<T>(f: impl FnOnce() -> T) -> T {
        // SAFETY: no arguments.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: the pseudo handle of this thread.
        assert_ne!(unsafe { ImpersonateAnonymousToken(thread) }, 0);
        let result = f();
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    }

    #[test]
    fn credentials_belong_to_one_user() {
        let current = Credentials::current_user();
        let first = context(&current).unwrap();
        assert!(first.credentials.key == context(&current).unwrap().credentials.key);
        let logon = current_logon().unwrap();
        assert_eq!(first.credentials.key.logon, Some(logon.id));

        as_anonymous(|| {
            assert_ne!(current_logon().unwrap(), logon);
            // Windows may have no credentials for them: what matters is that they do not get those of the others.
            if let Ok(other) = context(&current) {
                assert!(first.credentials.key != other.credentials.key);
                let handles = [&first, &other].map(|c| (c.credentials.handle.dwLower, c.credentials.handle.dwUpper));
                assert_ne!(handles[0], handles[1]);
            }
        });
        assert_eq!(current_logon().unwrap(), logon);

        // Kept, they stay those of the same user whoever the thread runs as, which it does as before afterwards.
        let kept = current.with_logon(Some(&logon));
        drop(first);
        as_anonymous(|| {
            let anonymous = current_logon().unwrap();
            let mut again = context(&kept.clone().with_logon(Some(&anonymous))).unwrap();
            assert_eq!(again.credentials.key.logon, Some(logon.id));
            assert!(!again.step(None).unwrap().0.is_empty());
            assert_eq!(current_logon().unwrap(), anonymous);
        });
        assert_eq!(current_logon().unwrap(), logon);

        // Given credentials are the same whoever the thread runs as.
        let given = Credentials::new("alice", "x").with_backend(crate::SspiBackend::System);
        let first = context(&given).unwrap();
        assert!(first.credentials.key.logon.is_none());
        assert_eq!(given.clone().with_logon(Some(&logon)).logon, None);
        as_anonymous(|| assert!(context(&given).unwrap().credentials.key == first.credentials.key));
    }
}
