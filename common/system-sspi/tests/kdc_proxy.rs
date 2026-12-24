//! Tickets through a KDC proxy.
//!
//! The live test needs `SYSTEM_SSPI_TEST_KDC_PROXY` (the `https://` URL of a proxy whose certificate this machine trusts),
//! `SYSTEM_SSPI_TEST_TARGET` (a service of the domain, such as `ldap/dc.example.com`), and an account that this machine or its
//! domain knows, `SYSTEM_SSPI_TEST_USER` (`DOMAIN\user`) and `SYSTEM_SSPI_TEST_PASSWORD`. Without them it does nothing.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]
#![expect(unsafe_code, reason = "calls into advapi32.dll")]

use std::io::Read as _;
use std::net::TcpListener;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::time::Duration;

use system_sspi::{Context, CurrentUser, Identity, KdcProxy, Options, Package, Protection};
use tracing as _;
use windows_sys::Win32::Security::{
    ImpersonateLoggedOnUser, LOGON32_LOGON_NETWORK_CLEARTEXT, LOGON32_PROVIDER_DEFAULT, LogonUserW, RevertToSelf,
};

fn through(proxy: &str) -> Options {
    Options::new(Protection::IntegrityAndPrivacy).with_kdc_proxy(Some(KdcProxy::from_url(proxy).unwrap()))
}

#[test]
fn windows_asks_the_proxy_for_an_account() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // One connection only: Windows tries again, and is refused then.
    let first_byte = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut first = [0];
        client.read_exact(&mut first).unwrap();
        first[0]
    });
    // A realm that nobody asked for yet, as Windows remembers what became of it.
    let realm = format!("r{}-{port}.example.com", std::process::id());
    let mut context = Context::new(
        Identity::account("alice", Some(&realm), "Correct horse 9"),
        Package::Kerberos,
        "host/server.example.com",
        through(&format!("https://127.0.0.1:{port}/KdcProxy")),
    )
    .unwrap();
    context.step(None).unwrap_err();
    const TLS_HANDSHAKE: u8 = 22;
    assert_eq!(first_byte.join().unwrap(), TLS_HANDSHAKE);
}

/// The user of a new logon session, as an application gets one that impersonates.
fn log_on(user: &str, domain: &str, password: &str) -> CurrentUser {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let mut token = core::ptr::null_mut();
    // SAFETY: the strings end with NUL, and the out pointer is valid.
    let is_done = unsafe {
        LogonUserW(
            wide(user).as_ptr(),
            wide(domain).as_ptr(),
            wide(password).as_ptr(),
            LOGON32_LOGON_NETWORK_CLEARTEXT,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    assert_ne!(is_done, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a token that nobody else closes.
    let _token = unsafe { OwnedHandle::from_raw_handle(token) };
    // SAFETY: the token is open.
    assert_ne!(unsafe { ImpersonateLoggedOnUser(token) }, 0);
    let current = CurrentUser::new();
    // SAFETY: no arguments.
    assert_ne!(unsafe { RevertToSelf() }, 0);
    current.unwrap()
}

#[test]
fn live_tickets_through_a_proxy() {
    let var = |name: &str| std::env::var(format!("SYSTEM_SSPI_TEST_{name}")).ok();
    let (Some(proxy), Some(target), Some(account), Some(password)) =
        (var("KDC_PROXY"), var("TARGET"), var("USER"), var("PASSWORD"))
    else {
        return;
    };
    let (domain, user) = account.split_once('\\').unwrap();
    let current = log_on(user, domain, &password);
    for identity in [
        Identity::account(user, Some(domain), &password),
        Identity::User(&current),
    ] {
        for package in [Package::Kerberos, Package::Negotiate] {
            let mut context = Context::new(identity, package, &target, through(&proxy)).unwrap();
            let token = context.step(None).unwrap().token;
            // Kerberos has a ticket in its first message, which NTLM's is much shorter than.
            assert!(token.len() > 500, "{package:?} of {identity:?}: {}", token.len());
        }
    }
}
