//! Sessions of the current Windows user, in an application that acts as one user after another.
//!
//! The server has to know the user: these tests run in a process that `runas /netonly` started for `EXAMPLE\alice`, with
//! the password of the other tests, and `IRONSMB_TEST_CURRENT_USER=1`.

use ironsmb_server::User;
use ironsmb_tokio::connector::SspiPackage;
use ironsmb_tokio::{ClientConfig, Credentials, DfsResolver};
use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
use windows_sys::Win32::System::Threading::GetCurrentThread;

use crate::common::{Fixture, PASSWORD, SHARE, USER, patient};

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
