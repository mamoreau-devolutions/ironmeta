//! Other users of this process, for the tests of the current user.

use core::future::{Future, poll_fn};
use core::ptr;
use core::task::Poll;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows_sys::Win32::Security::{
    GetTokenInformation, ImpersonateLoggedOnUser, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, LogonUserW,
    RevertToSelf, SecurityImpersonation, TOKEN_QUERY, TokenImpersonationLevel,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

/// Of every user.
pub(crate) const PASSWORD: &str = "P@ssw0rd";

/// A logon session with the credentials of `user` for the network, which nobody checks before they go to a server.
pub(crate) struct Logon(OwnedHandle);

impl Logon {
    /// `None` when Windows does not let this process act as another logon session.
    pub(crate) fn new(user: &str) -> Option<Self> {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (user, domain, password) = (wide(user), wide("EXAMPLE"), wide(PASSWORD));
        let mut token = ptr::null_mut();
        // SAFETY: the strings end with a zero, and `token` is valid for the call.
        let logged_on = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_NEW_CREDENTIALS,
                LOGON32_PROVIDER_WINNT50,
                &mut token,
            )
        };
        assert_ne!(logged_on, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: the call succeeded: the handle is open, and nobody else has it.
        let logon = Self(unsafe { OwnedHandle::from_raw_handle(token) });
        let level = logon.run(impersonation_level);
        if level < SecurityImpersonation {
            eprintln!("skipped: Windows does not let this process act as another logon session");
            return None;
        }
        Some(logon)
    }

    pub(crate) fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        // SAFETY: the handle is open.
        assert_ne!(unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) }, 0);
        let result = f();
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    }

    /// Runs `future` up to its first wait as this user, and the rest as that of the process.
    pub(crate) fn begin<T>(&self, future: impl Future<Output = T>) -> impl Future<Output = T> {
        let mut future = Box::pin(future);
        async move {
            let first = poll_fn(|cx| Poll::Ready(self.run(|| future.as_mut().poll(cx)))).await;
            assert!(first.is_pending(), "nothing waited: this tests nothing");
            future.await
        }
    }
}

fn impersonation_level() -> i32 {
    let mut token = ptr::null_mut();
    // SAFETY: no arguments.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: the pseudo handle of this thread, and `token` is valid for the call.
    assert_ne!(unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut token) }, 0);
    // SAFETY: the call succeeded: the handle is open, and nobody else has it.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let (mut level, mut len) = (0i32, 0u32);
    // SAFETY: the buffer is a SECURITY_IMPERSONATION_LEVEL, of 4 bytes.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenImpersonationLevel,
            ptr::from_mut(&mut level).cast(),
            4,
            &mut len,
        )
    };
    assert_ne!(read, 0);
    level
}
