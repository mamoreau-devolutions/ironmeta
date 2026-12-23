//! Sessions of the current Windows user, in an application that acts as one user after another.
//!
//! The server has to know the user: these tests run in a process that `runas /netonly` started for `EXAMPLE\alice`, with
//! the password of the other tests, and `IRONSMB_TEST_CURRENT_USER=1`. That of two users runs in such a process too, or
//! in an elevated one: Windows does not let others impersonate them.

use core::ptr;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::Barrier;

use ironsmb_server::User;
use ironsmb_tokio::connector::SspiPackage;
use ironsmb_tokio::{ClientConfig, Credentials, DfsResolver};
use windows_sys::Win32::Security::{
    GetTokenInformation, ImpersonateAnonymousToken, ImpersonateLoggedOnUser, LOGON32_LOGON_NEW_CREDENTIALS,
    LOGON32_PROVIDER_WINNT50, LogonUserW, RevertToSelf, SECURITY_IMPERSONATION_LEVEL, SecurityImpersonation,
    TOKEN_QUERY, TokenImpersonationLevel,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use crate::common::{Fixture, PASSWORD, SHARE, USER, credentials_for, patient};

/// The thread acts as the anonymous user, whom any process may impersonate, until this is dropped.
struct Anonymous;

impl Anonymous {
    #[expect(unsafe_code, reason = "calls into advapi32.dll")]
    fn impersonate() -> Self {
        // SAFETY: no arguments.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: the pseudo handle of this thread.
        assert_ne!(unsafe { ImpersonateAnonymousToken(thread) }, 0);
        Self
    }
}

impl Drop for Anonymous {
    #[expect(unsafe_code, reason = "calls into advapi32.dll")]
    fn drop(&mut self) {
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
    }
}

/// The user of this process, with other credentials for the network, as `runas /netonly` has: a logon session of its own.
struct Logon(OwnedHandle);

impl Logon {
    #[expect(unsafe_code, reason = "calls into advapi32.dll")]
    fn new(user: &str, password: &str) -> Self {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (user, domain, password) = (wide(user), wide("EXAMPLE"), wide(password));
        let mut token = ptr::null_mut();
        // SAFETY: NUL-terminated strings, and a place for the handle.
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
        Self(unsafe { OwnedHandle::from_raw_handle(token) })
    }

    /// Runs `f` as this user; `None` when Windows does not let this process do that.
    #[expect(unsafe_code, reason = "calls into advapi32.dll")]
    fn run<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        // SAFETY: an open token.
        assert_ne!(unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) }, 0);
        // Windows does not fail otherwise: it lets the thread know who the user is, and no more.
        let result = (impersonation_level() >= SecurityImpersonation).then(f);
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    }
}

#[expect(unsafe_code, reason = "calls into advapi32.dll")]
fn impersonation_level() -> SECURITY_IMPERSONATION_LEVEL {
    let mut token = ptr::null_mut();
    // SAFETY: no arguments.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: the pseudo handle of this thread, and a place for that of its token.
    assert_ne!(unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut token) }, 0);
    // SAFETY: the call succeeded: the handle is open, and nobody else has it.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut level: SECURITY_IMPERSONATION_LEVEL = 0;
    let mut len = 0;
    // SAFETY: the buffer is what this class fills, of the size given.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenImpersonationLevel,
            ptr::from_mut(&mut level).cast(),
            u32::try_from(size_of_val(&level)).expect("size"),
            &mut len,
        )
    };
    assert_ne!(read, 0);
    level
}

fn is_known() -> bool {
    std::env::var("IRONSMB_TEST_CURRENT_USER").is_ok_and(|value| !value.is_empty())
}

async fn server() -> Fixture {
    Fixture::with_config(|mut config| {
        config.users = vec![User::new(USER, PASSWORD).with_domain("EXAMPLE")];
        config
    })
    .await
}

fn current_user() -> Credentials {
    Credentials::current_user().with_package(SspiPackage::Ntlm)
}

// Everything runs on the thread of the test: whoever it acts as is the current user of all of it.
#[tokio::test]
async fn a_session_stays_with_its_user() {
    if !is_known() {
        return;
    }
    let fixture = server().await;
    let client = fixture.client(ClientConfig::default()).await;
    let session = client.authenticate(&current_user()).await.expect("authenticate");
    let other = fixture.client(ClientConfig::default()).await;
    let captured = current_user().with_current_logon().expect("capture");
    {
        let _anonymous = Anonymous::impersonate();
        session.reauthenticate().await.expect("reauthenticate");
        session.add_channel(fixture.addr()).await.expect("add a channel");
        session.reestablish(&other).await.expect("reestablish");
        let somebody = fixture.client(ClientConfig::default()).await;
        assert!(somebody.authenticate(&current_user()).await.is_err());
        let known = fixture.client(ClientConfig::default()).await;
        known.authenticate(&captured).await.expect("authenticate as captured");
    }
}

#[tokio::test]
async fn a_resolver_has_a_session_for_each_user() {
    if !is_known() {
        return;
    }
    let fixture = server().await;
    let path = format!("\\\\localhost:{}\\{SHARE}", fixture.addr().port());
    let resolver = DfsResolver::new(current_user(), patient(ClientConfig::default()));
    let first = resolver.resolve(&path).await.expect("resolve");
    {
        let _anonymous = Anonymous::impersonate();
        assert!(resolver.resolve(&path).await.is_err());
    }
    let again = resolver.resolve(&path).await.expect("resolve again");
    assert_eq!(
        first.tree.session().info().session_id,
        again.tree.session().info().session_id
    );
}

/// Two threads, each with a user of its own, log in at the same time: each gets the session of its own user, who stays that
/// of the session when it authenticates again.
#[tokio::test]
async fn two_users_at_the_same_time() {
    let users = [(USER, PASSWORD), ("bob", "Builder-2026")];
    let logons = users.map(|(user, password)| Logon::new(user, password));
    if logons[0].run(|| ()).is_none() {
        return;
    }
    let fixture = Fixture::with_config(|mut config| {
        config.users = users
            .map(|(user, password)| User::new(user, password).with_domain("EXAMPLE"))
            .into();
        config
    })
    .await;
    for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
        let credentials = Credentials::current_user().with_package(package);
        for _ in 0..5 {
            let mut clients = Vec::new();
            for _ in 0..users.len() {
                clients.push(fixture.client(ClientConfig::default()).await);
            }
            let start = Barrier::new(users.len());
            let captured = std::thread::scope(|scope| {
                let threads = logons
                    .iter()
                    .map(|logon| {
                        scope.spawn(|| {
                            logon.run(|| {
                                start.wait();
                                credentials.clone().with_current_logon().expect("capture")
                            })
                        })
                    })
                    .collect::<Vec<_>>();
                threads
                    .into_iter()
                    .map(|thread| thread.join().expect("thread").expect("impersonate"))
                    .collect::<Vec<_>>()
            });
            assert_ne!(captured[0].logon, captured[1].logon);
            let (first, second) = tokio::join!(
                clients[0].authenticate(&captured[0]),
                clients[1].authenticate(&captured[1])
            );
            let sessions = [first.expect("the first user"), second.expect("the second user")];
            for (session, (user, password)) in sessions.iter().zip(users) {
                session.reauthenticate().await.expect("reauthenticate");
                // The server takes nobody else than the user of the session.
                session
                    .reauthenticate_with(&credentials_for(user, password))
                    .await
                    .unwrap_or_else(|error| panic!("not a session of {user}: {error}"));
            }
        }
    }
}
