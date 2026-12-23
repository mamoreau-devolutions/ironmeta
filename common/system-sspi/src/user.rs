//! The user that a thread runs as.

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::ptr;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{ERROR_NO_TOKEN, GetLastError, HANDLE, LUID};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaFreeReturnBuffer, LsaGetLogonSessionData, SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, SecurityIdentification, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_STATISTICS,
    TOKEN_USER, TokenStatistics, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};

use crate::Error;
use crate::buffer::{to_u32, to_usize};

/// The user that a thread runs as: the one it impersonates, or that of the process.
///
/// Two of them are equal when they are of the same logon session: one user may have several, with other credentials for the
/// network. One whom a thread may only identify is not equal to the one it may act as. Windows does not give the identifier of
/// a session again before it restarts.
#[derive(Clone)]
pub struct CurrentUser {
    token: ThreadToken,
    sid: Vec<u8>,
    logon: u64,
    /// The thread may only tell who the user is.
    pub(crate) is_identification: bool,
}

impl CurrentUser {
    /// The user of the calling thread. One whom the thread may only identify cannot log in: that fails with
    /// [`Error::IdentificationOnly`].
    pub fn new() -> Result<Self, Error> {
        let thread_token = ThreadToken::current()?;
        let token = match &thread_token.0 {
            Some(token) => Arc::clone(token),
            None => {
                let mut handle: HANDLE = ptr::null_mut();
                // SAFETY: no arguments; a pseudo handle, which needs no closing.
                let process = unsafe { GetCurrentProcess() };
                // SAFETY: `handle` is valid for the call.
                if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) } == 0 {
                    return Err(Error::last("OpenProcessToken"));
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
                to_u32(size_of::<TOKEN_STATISTICS>())?,
                &mut len,
            )
        };
        if read == 0 {
            return Err(Error::last("GetTokenInformation"));
        }

        // TOKEN_USER, then the SID it points to: 68 bytes at most.
        let mut user = [0u64; 16];
        // SAFETY: the buffer is aligned for TOKEN_USER, and as large as the size says.
        let read = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                to_u32(size_of_val(&user))?,
                &mut len,
            )
        };
        if read == 0 {
            return Err(Error::last("GetTokenInformation"));
        }
        // SAFETY: the call wrote a TOKEN_USER at the start of `user`, which is aligned for it.
        let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: the SID is valid, inside `user`.
        let sid_len = to_usize(unsafe { GetLengthSid(sid) });
        // SAFETY: that many bytes, inside `user`, which outlives the slice.
        let sid = unsafe { core::slice::from_raw_parts(sid.cast::<u8>(), sid_len) }.to_vec();

        let id = statistics.AuthenticationId;
        // The level has a meaning for the token of a thread only.
        let is_identification = thread_token.0.is_some() && statistics.ImpersonationLevel <= SecurityIdentification;
        Ok(Self {
            token: thread_token,
            is_identification,
            sid,
            logon: u64::from(id.HighPart.cast_unsigned()) << 32 | u64::from(id.LowPart),
        })
    }

    /// The security identifier (SID) of the user, in its binary form.
    pub fn sid(&self) -> &[u8] {
        &self.sid
    }

    /// The identifier of the logon session.
    pub fn logon_id(&self) -> u64 {
        self.logon
    }

    /// Whether the credentials for the network are not those of the user, as after `runas /netonly`. Also `true` when Windows
    /// does not tell: only the user and administrators may ask.
    pub fn is_for_network_only(&self) -> bool {
        const NEW_CREDENTIALS: u32 = 9;
        let [a, b, c, d, e, f, g, h] = self.logon.to_le_bytes();
        let logon = LUID {
            LowPart: u32::from_le_bytes([a, b, c, d]),
            HighPart: i32::from_le_bytes([e, f, g, h]),
        };
        let mut data = ptr::null_mut::<SECURITY_LOGON_SESSION_DATA>();
        // SAFETY: both pointers are valid for the call.
        let status = unsafe { LsaGetLogonSessionData(&logon, &mut data) };
        if status != 0 || data.is_null() {
            return true;
        }
        // SAFETY: the call succeeded, so `data` points to the structure.
        let ty = unsafe { (*data).LogonType };
        // SAFETY: the system allocated `data`, which is freed once and not used after that.
        let _ = unsafe { LsaFreeReturnBuffer(data.cast()) };
        ty == NEW_CREDENTIALS
    }

    /// Makes the calling thread run as this user, until the result is dropped.
    pub fn impersonate(&self) -> Result<Impersonation, Error> {
        let before = Self::new()?;
        let is_other = before != *self;
        if is_other {
            self.token.set()?;
        }
        Ok(Impersonation {
            before: is_other.then_some(before.token),
            thread: PhantomData,
        })
    }
}

impl PartialEq for CurrentUser {
    fn eq(&self, other: &Self) -> bool {
        self.logon == other.logon && self.sid == other.sid && self.is_identification == other.is_identification
    }
}

impl Eq for CurrentUser {}

impl Hash for CurrentUser {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.logon.hash(state);
    }
}

impl fmt::Debug for CurrentUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentUser")
            .field("logon", &self.logon)
            .finish_non_exhaustive()
    }
}

/// The calling thread runs as another user until this is dropped.
#[derive(Debug)]
pub struct Impersonation {
    before: Option<ThreadToken>,
    /// It belongs to a thread.
    thread: PhantomData<*const ()>,
}

impl Impersonation {
    /// Makes the calling thread run as the process does.
    pub(crate) fn of_process() -> Result<Self, Error> {
        let before = ThreadToken::current()?;
        let is_other = before.0.is_some();
        if is_other {
            ThreadToken(None).set()?;
        }
        Ok(Self {
            before: is_other.then_some(before),
            thread: PhantomData,
        })
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        if self.before.as_ref().is_some_and(|before| before.set().is_err()) {
            // The thread would go on as somebody else.
            std::process::abort();
        }
    }
}

/// The token that a thread impersonates a user with; none when it runs as the process does.
#[derive(Debug, Clone)]
struct ThreadToken(Option<Arc<OwnedHandle>>);

impl ThreadToken {
    /// That of the calling thread.
    fn current() -> Result<Self, Error> {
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
            Err(Error::last("OpenThreadToken"))
        }
    }

    fn set(&self) -> Result<(), Error> {
        let handle = self.0.as_ref().map_or(ptr::null_mut(), |token| token.as_raw_handle());
        // SAFETY: a null thread is the calling one, and a null token ends its impersonation; the handle is open.
        if unsafe { SetThreadToken(ptr::null(), handle) } == 0 {
            return Err(Error::last("SetThreadToken"));
        }
        Ok(())
    }
}
