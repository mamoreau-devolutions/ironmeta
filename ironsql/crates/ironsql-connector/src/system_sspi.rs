//! The Windows SSPI library (`secur32.dll`) as an SSPI backend.
//!
//! Unlike `sspi-rs`, it can log in as the current user (no user name and password), and it uses the system's
//! Kerberos ticket cache, KDC discovery and policies.
//!
//! Credentials handles are shared by all the contexts of one identity: acquiring explicit credentials for a user
//! while another context of that user is between rounds makes that context fail with `SEC_E_INVALID_TOKEN`.

#![expect(unsafe_code, reason = "calls into secur32.dll")]

use core::marker::PhantomData;
use core::ptr;
use std::collections::HashMap;
use std::hash::RandomState;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_NO_TOKEN, GetLastError, HANDLE, LUID, SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED,
    SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, CompleteAuthToken, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
    ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_INTEGRITY, ISC_REQ_MUTUAL_AUTH, InitializeSecurityContextW, LsaFreeReturnBuffer,
    LsaGetLogonSessionData, SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_CRED_OUTBOUND,
    SECURITY_LOGON_SESSION_DATA, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER, TokenStatistics,
    TokenUser,
};
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};

use crate::config::{SspiCredentials, SspiPackage};
use crate::{ConnectorError, ConnectorResult, WindowsUser};

/// A client security context of the Windows SSPI library.
pub(crate) struct SystemContext {
    credentials: SharedCredentials,
    context: Option<SecHandle>,
    /// The current user, when the credentials are theirs.
    pub(crate) user: Option<WindowsUser>,
    target: Vec<u16>,
}

impl SystemContext {
    pub(crate) fn new(credentials: &SspiCredentials, target: &str) -> ConnectorResult<Self> {
        Ok(Self {
            user: if credentials.username.is_empty() {
                WindowsUser::current()?
            } else {
                None
            },
            credentials: SharedCredentials::acquire(credentials)?,
            context: None,
            target: wide(target),
        })
    }

    /// Runs one `InitializeSecurityContextW` round, returning the token to send and whether the context is
    /// complete.
    pub(crate) fn step(
        &mut self,
        server_token: Option<&[u8]>,
        channel_bindings: Option<&[u8]>,
    ) -> ConnectorResult<(Vec<u8>, bool)> {
        // SSPI takes mutable pointers to input buffers but does not write to them; copies keep this sound.
        let mut token = server_token.map(<[u8]>::to_vec);
        let mut bindings = channel_bindings.map(<[u8]>::to_vec);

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
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH | ISC_REQ_INTEGRITY,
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
                channel_bindings = channel_bindings.map(<[u8]>::len),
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

/// What the token of a thread says about its user.
pub(crate) struct CurrentToken {
    pub(crate) token: ThreadToken,
    pub(crate) sid: Vec<u8>,
    /// The identifier of the logon session.
    pub(crate) logon: u64,
}

impl CurrentToken {
    /// `true` when the credentials for the network are not those of the user, as far as one may know.
    pub(crate) fn is_for_network_only(&self) -> bool {
        const NEW_CREDENTIALS: u32 = 9;
        let bytes = self.logon.to_le_bytes();
        let logon = LUID {
            LowPart: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            HighPart: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        };
        let mut data = ptr::null_mut::<SECURITY_LOGON_SESSION_DATA>();
        // SAFETY: both pointers are valid for the call.
        let status = unsafe { LsaGetLogonSessionData(&logon, &mut data) };
        if status != 0 || data.is_null() {
            // Only the user and administrators may ask. When unsure, sessions are kept apart.
            return true;
        }
        // SAFETY: the call succeeded, so `data` points to the structure.
        let ty = unsafe { (*data).LogonType };
        // SAFETY: the system allocated `data`, which is freed once and not used after that.
        let _ = unsafe { LsaFreeReturnBuffer(data.cast()) };
        ty == NEW_CREDENTIALS
    }
}

fn last_error(function: &'static str) -> ConnectorError {
    ConnectorError::config(format!("{function}: {}", std::io::Error::last_os_error()))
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

    /// Makes the calling thread run as this user until the result is dropped.
    pub(crate) fn impersonate(&self) -> ConnectorResult<Impersonation> {
        let before = Self::current()?;
        if self.0.is_some() || before.0.is_some() {
            self.set()?;
        }
        Ok(Impersonation {
            before,
            thread: PhantomData,
        })
    }

    fn set(&self) -> ConnectorResult<()> {
        let handle = self.0.as_ref().map_or(ptr::null_mut(), |token| token.as_raw_handle());
        // SAFETY: a null thread is the calling one, and a null token ends its impersonation; the handle is open.
        if unsafe { SetThreadToken(ptr::null(), handle) } == 0 {
            return Err(last_error("SetThreadToken"));
        }
        Ok(())
    }
}

/// The calling thread runs as another user until this is dropped.
pub(crate) struct Impersonation {
    before: ThreadToken,
    /// It belongs to a thread.
    thread: PhantomData<*const ()>,
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        if self.before.set().is_err() {
            // The thread would go on as somebody else.
            std::process::abort();
        }
    }
}

/// Reads the token of the calling thread, or of the process when the thread does not impersonate anyone.
pub(crate) fn current_token() -> ConnectorResult<CurrentToken> {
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

    // TOKEN_USER, then the SID it points to: 68 bytes at most.
    let mut user = [0u64; 16];
    // SAFETY: the buffer is aligned for TOKEN_USER, and as large as the size says.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            len_u32(size_of_val(&user))?,
            &mut len,
        )
    };
    if read == 0 {
        return Err(last_error("GetTokenInformation"));
    }
    // SAFETY: the call wrote a TOKEN_USER at the start of `user`, which is aligned for it.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: the SID is valid, inside `user`.
    let sid_len = usize::try_from(unsafe { GetLengthSid(sid) }).unwrap_or(0);
    // SAFETY: that many bytes, inside `user`, which outlives the slice.
    let sid = unsafe { core::slice::from_raw_parts(sid.cast::<u8>(), sid_len) }.to_vec();
    let id = statistics.AuthenticationId;
    let [a, b, c, d] = id.LowPart.to_le_bytes();
    let [e, f, g, h] = id.HighPart.to_le_bytes();
    Ok(CurrentToken {
        token: thread_token,
        sid,
        logon: u64::from_le_bytes([a, b, c, d, e, f, g, h]),
    })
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
    fn acquire(credentials: &SspiCredentials) -> ConnectorResult<Self> {
        let package = wide(match credentials.package {
            SspiPackage::Negotiate => "Negotiate",
            SspiPackage::Kerberos => "Kerberos",
            SspiPackage::Ntlm => "NTLM",
        });
        let explicit = !credentials.username.is_empty();
        // `DOMAIN\user` is split; `user@REALM` is passed whole as the user name, which SSPI accepts.
        let (domain, user) = match credentials.username.split_once('\\') {
            Some((domain, user)) => (domain, user),
            None => (
                credentials.domain.as_deref().unwrap_or(""),
                credentials.username.as_str(),
            ),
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
            logon: if explicit { None } else { Some(current_token()?.logon) },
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

        let handle = acquire_credentials_handle(&key, &credentials.password)?;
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
        let current = SspiCredentials {
            package: SspiPackage::Ntlm,
            ..SspiCredentials::default()
        };
        let context = SystemContext::new(&current, "MSSQLSvc/db").unwrap();
        let same = SystemContext::new(&current, "MSSQLSvc/db").unwrap();
        assert!(context.credentials.key == same.credentials.key);
        assert_eq!(context.user, same.user);
        assert!(context.user.as_ref().unwrap().is_current());

        as_anonymous(|| {
            assert!(!context.user.as_ref().unwrap().is_current());
            // Windows may have no credentials for them: what matters is that they do not get those of the others.
            if let Ok(other) = SystemContext::new(&current, "MSSQLSvc/db") {
                assert!(context.credentials.key != other.credentials.key);
                assert!(other.user.as_ref().unwrap().is_current());
            }
        });
        assert!(context.user.as_ref().unwrap().is_current());

        // The user who was current when the connection started, whoever is now.
        let (other, logon) =
            as_anonymous(|| (WindowsUser::current().unwrap().unwrap(), current_token().unwrap().logon));
        assert_eq!(other.run(|| current_token().unwrap().logon).unwrap(), logon);
        assert!(context.user.as_ref().unwrap().is_current());
        as_anonymous(|| {
            let user = context.user.as_ref().unwrap();
            let again = user
                .run(|| SystemContext::new(&current, "MSSQLSvc/db"))
                .unwrap()
                .unwrap();
            assert!(again.credentials.key == context.credentials.key);
            assert_eq!(current_token().unwrap().logon, logon);
        });

        let given = SspiCredentials {
            username: String::from("alice"),
            password: String::from("x"),
            ..current
        };
        assert_eq!(SystemContext::new(&given, "MSSQLSvc/db").unwrap().user, None);
    }
}
