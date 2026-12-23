//! Whom the current user's credentials stand for: the user of the thread that made the call, although the bind comes
//! later, when the task may run on a thread that impersonates nobody.

#![cfg(windows)]
#![expect(clippy::unwrap_used, reason = "test code")]
#![expect(clippy::print_stderr, reason = "says what it skips")]
#![expect(unsafe_code, reason = "impersonates a user")]

#[path = "common/memory.rs"]
mod memory;

use core::future::{Future, poll_fn};
use core::pin::pin;
use core::ptr;
use core::task::Poll;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::Arc;

use ironldap_connector::{Credentials, Direction, Verdict};
use ironldap_pdu::{BindRequest, Filter, LdapMessage, LdapUrl, SearchRequest, SearchScope};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::proxy::{self, ProxyConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, Connector, DomainControllerLocator, ReferralFollower};
use windows_sys::Win32::Security::{
    GetTokenInformation, ImpersonateLoggedOnUser, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, LogonUserW,
    RevertToSelf, SecurityImpersonation, TOKEN_QUERY, TokenImpersonationLevel,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

const BASE: &str = "DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
const REMOTE_URL: &str = "ldap://remote.example.com/OU=Remote,DC=example,DC=com";

/// A logon session with the credentials of `user` for the network, which nobody checks before they go to a server.
struct Logon(OwnedHandle);

impl Logon {
    /// `None` when Windows does not let this process act as another logon session.
    fn new(user: &str) -> Option<Self> {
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

    fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        // SAFETY: the handle is open.
        assert_ne!(unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) }, 0);
        let result = f();
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    }

    /// Runs `future` up to its first wait as this user, and the rest as that of the process.
    fn begin<T>(&self, future: impl Future<Output = T>) -> impl Future<Output = T> {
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

fn start() -> u16 {
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            format!("OU=Far,{BASE}"),
            [
                ("objectClass", vec!["referral", "extensibleObject"]),
                ("ref", vec![REMOTE_URL]),
            ],
        );
    for name in ["alice", "bob"] {
        directory = directory.with_entry(
            format!("CN={name},{BASE}"),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec![name]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    }
    memory::serve(Server::new(directory, ServerConfig::default())).0
}

/// As the current user, with NTLM: nobody has to be asked for a ticket. Connecting waits.
fn config(port: u16) -> ClientConfig {
    let mut config = memory::client_config(port).with_auth(Auth::Sicily(Credentials::current_user()));
    config.connector = Some(Connector::new(|_, port| async move {
        tokio::task::yield_now().await;
        memory::connect(port)
    }));
    config
}

async fn assert_is(client: &Client, name: &str) {
    let identity = client.who_am_i().await.unwrap().to_ascii_lowercase();
    assert!(identity.contains(name), "{identity} is not {name}");
}

#[tokio::test]
async fn a_bind_is_of_the_user_who_asked_for_it() {
    let (Some(alice), Some(bob)) = (Logon::new("alice"), Logon::new("bob")) else {
        return;
    };
    let config = config(start());
    let client = alice.begin(Client::connect(&config)).await.unwrap();
    assert_is(&client, "alice").await;

    // One rebind at a time: the second waits for the first.
    let (first, second) = tokio::join!(
        biased;
        client.rebind(Auth::Sicily(Credentials::new("EXAMPLE\\alice", PASSWORD))),
        bob.begin(client.rebind(config.auth.clone())),
    );
    first.unwrap();
    second.unwrap();
    assert_is(&client, "bob").await;

    let locator = DomainControllerLocator::default();
    let servers = [String::from("127.0.0.1")];
    let client = alice.begin(locator.connect_to(&config, &servers)).await.unwrap();
    assert_is(&client, "alice").await;

    // Kept before the task goes to another thread.
    let mut kept = config.clone();
    alice.run(|| kept.keep_current_user()).unwrap();
    assert_is(&Client::connect(&kept).await.unwrap(), "alice").await;
    assert_is(&bob.begin(Client::connect(&kept)).await.unwrap(), "alice").await;
}

#[tokio::test]
async fn a_followed_reference_is_for_the_user_who_searched() {
    let (Some(alice), Some(bob)) = (Logon::new("alice"), Logon::new("bob")) else {
        return;
    };
    let port = start();
    // `configure` can also be the one that gives the credentials.
    let follower = ReferralFollower::new(config(port).with_auth(Auth::None))
        .with_address_map(Arc::new(move |_: &str, _| (String::from("127.0.0.1"), port)))
        .with_configure(|_, config| async move {
            tokio::task::yield_now().await;
            Ok(config.with_auth(Auth::Sicily(Credentials::current_user())))
        });
    let url = LdapUrl::parse(REMOTE_URL).unwrap();
    let client = alice.begin(Client::connect(&config(port))).await.unwrap();
    let request = SearchRequest::new(
        BASE,
        SearchScope::WholeSubtree,
        Filter::parse("(objectClass=user)").unwrap(),
    );
    let _ = alice
        .begin(follower.search(&client, request, Vec::new()))
        .await
        .unwrap();
    // The connection that the search opened.
    let opened = alice.run(|| pollster(follower.connect(&url))).unwrap();
    assert_is(&opened, "alice").await;
    let other = bob.begin(follower.connect(&url)).await.unwrap();
    assert_is(&other, "bob").await;
    assert_is(&opened, "alice").await;
}

/// The result of a future that has nothing to wait for.
fn pollster<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut core::task::Context::from_waker(core::task::Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("another connection is being opened"),
    }
}

#[tokio::test]
async fn a_proxy_binds_as_the_user_who_started_it() {
    let Some(alice) = Logon::new("alice") else {
        return;
    };
    let config = ProxyConfig::new(config(start()));
    let mut listener = memory::Listener::bind();
    let mut client = memory::client_config(listener.port()).with_auth(Auth::Simple {
        name: String::from("CN=Gateway"),
        password: String::from("token"),
    });
    client.allow_cleartext_password = true;
    let proxy = async {
        let stream = listener.accept().await;
        let everyone = |_: &BindRequest| Ok(());
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        alice.begin(proxy::terminate(stream, &config, everyone, forward)).await
    };
    let client = async {
        let client = Client::connect(&client).await.unwrap();
        assert_is(&client, "alice").await;
        client.unbind().unwrap();
    };
    let (served, ()) = tokio::join!(proxy, client);
    served.unwrap();
}
