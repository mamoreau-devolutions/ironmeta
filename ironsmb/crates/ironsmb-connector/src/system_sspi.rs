//! The Windows SSPI library (`secur32.dll`) as an SSPI backend.
//!
//! Unlike `sspi-rs`, it can log in as the current user (no user name and password), and it uses the system's
//! Kerberos ticket cache, KDC discovery and policies.
//!
//! Credentials handles are shared by all the contexts of one identity: acquiring explicit credentials for a user
//! while another context of that user is between rounds makes that context fail with `SEC_E_INVALID_TOKEN`.

#![expect(unsafe_code, reason = "calls into secur32.dll")]

use core::ptr;
use std::collections::HashMap;
use std::hash::{Hash, Hasher, RandomState};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_TOKEN, GetLastError, HANDLE, SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED,
    SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, CompleteAuthToken, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
    ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_INTEGRITY, ISC_REQ_MUTUAL_AUTH, InitializeSecurityContextW,
    QueryContextAttributesW, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_SESSION_KEY, SECPKG_CRED_OUTBOUND,
    SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc, SecPkgContext_SessionKey,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics};
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};

use crate::config::{Credentials, SspiPackage};
use crate::{ConnectorError, ConnectorResult};

/// A client security context of the Windows SSPI library.
pub(crate) struct SystemContext {
    credentials: Arc<SharedCredentials>,
    context: Option<SecHandle>,
    target: Vec<u16>,
}

impl SystemContext {
    pub(crate) fn new(credentials: &Credentials, target: &str) -> ConnectorResult<Self> {
        Ok(Self {
            credentials: match &credentials.logon {
                Some(logon) if credentials.username.is_empty() => {
                    if logon.0.key.package != package_name(credentials.package) {
                        return Err(ConnectorError::config(
                            "the credentials of the current user are those of another package",
                        ));
                    }
                    Arc::clone(&logon.0)
                }
                _ => Arc::new(SharedCredentials::acquire(credentials)?),
            },
            context: None,
            target: wide(target),
        })
    }

    /// Runs one `InitializeSecurityContextW` round, returning the token to send and whether the context is
    /// complete.
    pub(crate) fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<(Vec<u8>, bool)> {
        // SSPI takes mutable pointers to input buffers but does not write to them; copies keep this sound.
        let mut token = server_token.map(<[u8]>::to_vec);

        let mut input_buffers = Vec::with_capacity(1);
        if let Some(token) = token.as_mut() {
            input_buffers.push(SecBuffer {
                cbBuffer: len_u32(token.len())?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: token.as_mut_ptr().cast(),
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

    /// Queries `SECPKG_ATTR_SESSION_KEY` of the established context.
    pub(crate) fn session_key(&self) -> ConnectorResult<Vec<u8>> {
        let context = self
            .context
            .as_ref()
            .ok_or(ConnectorError::InvalidState("no security context"))?;
        let mut key = SecPkgContext_SessionKey {
            SessionKeyLength: 0,
            SessionKey: ptr::null_mut(),
        };
        // SAFETY: the context handle is valid and `key` is the structure this attribute fills.
        let status =
            unsafe { QueryContextAttributesW(context, SECPKG_ATTR_SESSION_KEY, ptr::from_mut(&mut key).cast()) };
        check("QueryContextAttributesW", status)?;
        if key.SessionKey.is_null() {
            return Ok(Vec::new());
        }
        let len = usize::try_from(key.SessionKeyLength).unwrap_or(0);
        // SAFETY: SSPI allocated `SessionKeyLength` bytes at `SessionKey`.
        let bytes = unsafe { core::slice::from_raw_parts(key.SessionKey, len) }.to_vec();
        // SAFETY: the key buffer was allocated by SSPI and is freed once.
        let _ = unsafe { FreeContextBuffer(key.SessionKey.cast()) };
        Ok(bytes)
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

/// The identifier of the logon session of the calling thread's user: the one it impersonates, or that of the process.
/// Windows does not give an identifier again before it restarts, so one that has ended never becomes another user's.
fn current_logon() -> ConnectorResult<u64> {
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle is open, and closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
    fn last_error(function: &'static str) -> ConnectorError {
        ConnectorError::config(format!("{function}: {}", std::io::Error::last_os_error()))
    }

    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: no arguments; a pseudo handle, which needs no closing.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: `handle` is valid for the call. The process opens the token (1), as the impersonated user may not be
    // allowed to.
    if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut handle) } == 0 {
        // SAFETY: no pointers.
        if unsafe { GetLastError() } != ERROR_NO_TOKEN {
            return Err(last_error("OpenThreadToken"));
        }
        // SAFETY: no arguments; a pseudo handle, which needs no closing.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `handle` is valid for the call.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
    }
    let token = Token(handle);

    let mut statistics = TOKEN_STATISTICS::default();
    let mut len = 0u32;
    // SAFETY: the buffer is a TOKEN_STATISTICS, as large as the size says.
    let read = unsafe {
        GetTokenInformation(
            token.0,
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
    let [a, b, c, d] = id.LowPart.to_le_bytes();
    let [e, f, g, h] = id.HighPart.to_le_bytes();
    Ok(u64::from_le_bytes([a, b, c, d, e, f, g, h]))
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
pub(crate) struct SharedCredentials {
    key: CredentialsKey,
    handle: SecHandle,
}

impl PartialEq for SharedCredentials {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for SharedCredentials {}

impl Hash for SharedCredentials {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key.hash(state);
    }
}

fn package_name(package: SspiPackage) -> Vec<u16> {
    wide(match package {
        SspiPackage::Negotiate => "Negotiate",
        SspiPackage::Kerberos => "Kerberos",
        SspiPackage::Ntlm => "NTLM",
    })
}

impl SharedCredentials {
    pub(crate) fn acquire(credentials: &Credentials) -> ConnectorResult<Self> {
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
            package: package_name(credentials.package),
            user: wide_no_nul(user),
            domain: wide_no_nul(domain),
            password_hash: if explicit {
                password_hash(&credentials.password)
            } else {
                0
            },
            logon: if explicit { None } else { Some(current_logon()?) },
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
    use windows_sys::Win32::Foundation::SEC_E_NO_CREDENTIALS;
    use windows_sys::Win32::Security::{
        ImpersonateAnonymousToken, ImpersonateLoggedOnUser, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50,
        LogonUserW, RevertToSelf,
    };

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

    /// Runs `f` as this user with other credentials for the network, as `runas /netonly` does: a logon session of its
    /// own. `None` when Windows does not let this process impersonate it.
    fn as_another_logon<T>(f: impl FnOnce() -> T) -> Option<T> {
        let mut token = ptr::null_mut();
        let (user, domain, password) = (wide("alice"), wide("EXAMPLE"), wide("not checked"));
        // SAFETY: nul-terminated strings, and a place for the handle.
        let logged_on = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_NEW_CREDENTIALS,
                LOGON32_PROVIDER_WINNT50,
                &raw mut token,
            )
        };
        assert_ne!(logged_on, 0);
        // SAFETY: the token of the logon above.
        let impersonated = unsafe { ImpersonateLoggedOnUser(token) };
        let result = (impersonated != 0).then(f);
        // SAFETY: no arguments; does nothing to a thread that impersonates nobody.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        // SAFETY: owned here.
        unsafe { CloseHandle(token) };
        result
    }

    fn is_shared(a: &SharedCredentials, b: &SharedCredentials) -> bool {
        (a.handle.dwLower, a.handle.dwUpper) == (b.handle.dwLower, b.handle.dwUpper)
    }

    #[test]
    fn credentials_belong_to_one_user() {
        let current = Credentials::current_user().with_package(SspiPackage::Ntlm);
        let own = SharedCredentials::acquire(&current).unwrap();
        assert!(is_shared(&own, &SharedCredentials::acquire(&current).unwrap()));

        // Windows may have no credentials for them: what matters is that they do not get those of the others.
        if let Ok(other) = as_anonymous(|| SharedCredentials::acquire(&current)) {
            assert!(!is_shared(&own, &other));
        }
        assert!(is_shared(&own, &SharedCredentials::acquire(&current).unwrap()));
    }

    #[test]
    fn credentials_stay_with_the_user_they_were_made_for() {
        let current = Credentials::current_user().with_package(SspiPackage::Ntlm);
        let kept = current.clone().with_current_logon().unwrap();
        let own = SystemContext::new(&current, "cifs/server").unwrap();
        as_anonymous(|| {
            let again = kept.clone().with_current_logon().unwrap();
            assert_eq!(again.logon, kept.logon);
            let mut context = SystemContext::new(&again, "cifs/server").unwrap();
            assert!(is_shared(&context.credentials, &own.credentials));
            assert!(!context.step(None).unwrap().0.is_empty());
            if let Ok(other) = current.clone().with_current_logon() {
                assert_ne!(other.logon, kept.logon);
            }
        });

        // Only the current user has a logon session here, and one package.
        let alice = Credentials::new("alice", "x").with_current_logon().unwrap();
        assert_eq!(alice.logon, None);
        assert_eq!(Credentials::anonymous().with_current_logon().unwrap().logon, None);
        assert!(SystemContext::new(&kept.with_package(SspiPackage::Kerberos), "cifs/server").is_err());
    }

    #[test]
    fn a_user_captured_earlier_is_used_from_another_thread() {
        let current = Credentials::current_user().with_package(SspiPackage::Ntlm);
        let own = SystemContext::new(&current, "cifs/server").unwrap();
        let theirs = match as_another_logon(|| current.with_current_logon()) {
            Some(Err(ConnectorError::SystemSspi { status, .. })) if status == SEC_E_NO_CREDENTIALS => None,
            theirs => theirs,
        };
        let Some(theirs) = theirs else {
            // Only administrators may act as another logon.
            return;
        };
        let theirs = theirs.unwrap();
        let logon = theirs.logon.clone().unwrap();
        let context = std::thread::spawn(move || SystemContext::new(&theirs, "cifs/server").unwrap())
            .join()
            .unwrap();
        assert!(is_shared(&context.credentials, &logon.0));
        assert!(!is_shared(&context.credentials, &own.credentials));
    }

    #[test]
    fn a_thread_that_impersonates_has_its_own_logon() {
        let own = current_logon().unwrap();
        assert_ne!(as_anonymous(current_logon).unwrap(), own);
        assert_eq!(std::thread::spawn(|| current_logon().unwrap()).join().unwrap(), own);
        assert_eq!(current_logon().unwrap(), own);
    }
}
