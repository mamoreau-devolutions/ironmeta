//! Logins against Windows' own server side, in this process: no network, and no domain.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)]
#![expect(unsafe_code, reason = "calls into secur32.dll")]

mod server;

use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use server::Server;
use system_sspi::{Buffer, Context, CurrentUser, Error, Identity, Options, Package, Protection};
use tracing as _;
use windows_sys::Win32::Foundation::{HANDLE, SEC_E_INVALID_TOKEN, SEC_E_OK};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, FreeCredentialsHandle, SECPKG_CRED_OUTBOUND,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, ImpersonateAnonymousToken, RevertToSelf, SecurityIdentification, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY, TokenImpersonation,
};
use windows_sys::Win32::System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, SetThreadToken};

/// Exchanges the tokens to the end.
fn log_in(client: &mut Context, server: &mut Server) {
    let mut answer = None;
    for _ in 0..6 {
        let step = client.step(answer.as_deref()).unwrap();
        if step.token.is_empty() {
            assert!(step.complete);
            return;
        }
        let (token, done) = server.accept(&step.token).unwrap();
        if done && step.complete && token.is_empty() {
            return;
        }
        answer = Some(token);
    }
    panic!("the login does not end");
}

fn logged_in(identity: Identity<'_>, package: Package, dce_style: bool) -> (Context, Server) {
    let options = Options::new(Protection::IntegrityAndPrivacy).with_dce_style(dce_style);
    let mut client = Context::new(identity, package, "host/localhost", options).unwrap();
    let name = if package == Package::Negotiate {
        "Negotiate"
    } else {
        "NTLM"
    };
    let mut server = Server::new(name, dce_style);
    log_in(&mut client, &mut server);
    (client, server)
}

#[test]
fn the_current_user_logs_in_and_exchanges_messages() {
    for (package, dce_style) in [
        (Package::Ntlm, false),
        (Package::Ntlm, true),
        (Package::Negotiate, false),
        (Package::Negotiate, true),
    ] {
        let (mut client, server) = logged_in(Identity::CurrentUser, package, dce_style);
        let attributes = client.attributes();
        assert!(attributes.integrity && attributes.privacy && !attributes.delegation);
        // Windows reports a proof of the server's identity for NTLM too.
        assert_eq!(
            attributes.mutual_authentication,
            client.package().unwrap() == Package::Kerberos
        );
        let key = client.session_key().unwrap();
        assert!(!key.is_empty());
        assert_eq!(key, server.session_key());

        let sizes = client.sizes().unwrap();
        for seal in [false, true, true, false] {
            let size = if seal { sizes.security_trailer } else { sizes.signature };
            let (mut header, mut body, mut token) = (*b"header", b"a message".to_vec(), vec![0; size]);
            let mut buffers = [
                Buffer::ReadOnlyWithChecksum(&mut header),
                Buffer::Data(&mut body),
                Buffer::Token(&mut token),
            ];
            let lengths = if seal {
                client.encrypt(&mut buffers)
            } else {
                client.sign(&mut buffers)
            }
            .unwrap();
            assert_eq!(body == b"a message", !seal);
            let token = &mut token[..lengths.token];
            assert_eq!(server.receive(&mut header, &mut body, token, seal), SEC_E_OK);
            assert_eq!((&header, body.as_slice()), (b"header", b"a message".as_slice()));

            let mut token = vec![0; size];
            server.send(&mut header, &mut body, &mut token, seal);
            let mut buffers = [
                Buffer::ReadOnlyWithChecksum(&mut header),
                Buffer::Data(&mut body),
                Buffer::Token(&mut token),
            ];
            if seal {
                client.decrypt(&mut buffers)
            } else {
                client.verify(&mut buffers)
            }
            .unwrap();
            assert_eq!(body, b"a message");
        }

        // A header changed on the way.
        let (mut header, mut body, mut token) = (*b"header", b"a message".to_vec(), vec![0; sizes.signature]);
        server.send(&mut header, &mut body, &mut token, false);
        header[0] ^= 1;
        let error = client
            .verify(&mut [
                Buffer::ReadOnlyWithChecksum(&mut header),
                Buffer::Data(&mut body),
                Buffer::Token(&mut token),
            ])
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Windows {
                    function: "VerifySignature",
                    ..
                }
            ),
            "{error}"
        );
    }
}

#[test]
fn a_message_in_one_token() {
    let (mut client, server) = logged_in(Identity::CurrentUser, Package::Ntlm, false);
    let sizes = client.sizes().unwrap();
    let mut wrapped = client.wrap(b"a message").unwrap();
    let (token, body) = wrapped.split_at_mut(sizes.security_trailer);
    assert_eq!(server.receive(&mut [], body, token, true), SEC_E_OK);
    assert_eq!(body, b"a message");

    let (mut body, mut token) = (b"an answer".to_vec(), vec![0; sizes.security_trailer]);
    server.send(&mut [], &mut body, &mut token, true);
    token.extend_from_slice(&body);
    assert_eq!(client.unwrap(&token).unwrap(), b"an answer");
    assert!(client.unwrap(&token).is_err(), "a replay");
}

#[test]
fn a_user_captured_by_another_thread_logs_in() {
    let user = std::thread::spawn(|| CurrentUser::new().unwrap()).join().unwrap();
    let (client, server) = logged_in(Identity::User(&user), Package::Ntlm, false);
    assert_eq!(client.session_key().unwrap(), server.session_key());
}

#[test]
fn an_unknown_account_is_refused() {
    let identity = Identity::account("nobody-of-this-machine", Some("."), "not a password");
    let mut client = Context::new(identity, Package::Ntlm, "host/localhost", Options::default()).unwrap();
    let mut server = Server::new("NTLM", false);
    let negotiate = client.step(None).unwrap();
    assert!(!negotiate.complete);
    let (challenge, _) = server.accept(&negotiate.token).unwrap();
    let authenticate = client.step(Some(&challenge)).unwrap();
    assert!(authenticate.complete);
    server.accept(&authenticate.token).unwrap_err();
}

/// A client that asked for protection has it or fails, whatever flags of the server's challenge were cleared on the way.
#[test]
fn no_challenge_turns_protection_off() {
    let identity = Identity::account("nobody-of-this-machine", Some("."), "not a password");
    for package in [Package::Ntlm, Package::Negotiate] {
        for protection in [Protection::Integrity, Protection::IntegrityAndPrivacy] {
            // SIGN, SEAL, both, ALWAYS_SIGN, EXTENDED_SESSIONSECURITY, 128, KEY_EXCH, and all of them ([MS-NLMP] 2.2.2.5).
            for cleared in [
                0x10u32,
                0x20,
                0x30,
                0x8000,
                0x8_0000,
                0x2000_0000,
                0x4000_0000,
                0x6008_8030,
            ] {
                let mut client = Context::new(identity, package, "host/localhost", Options::new(protection)).unwrap();
                let name = if package == Package::Ntlm { "NTLM" } else { "Negotiate" };
                let mut server = Server::new(name, false);
                let (mut challenge, _) = server.accept(&client.step(None).unwrap().token).unwrap();
                let start = challenge.windows(8).position(|w| w == b"NTLMSSP\0").unwrap() + 20;
                let flags = &mut challenge[start..start + 4];
                let value = u32::from_le_bytes(flags.try_into().unwrap());
                flags.copy_from_slice(&(value & !cleared).to_le_bytes());

                let step = client.step(Some(&challenge));
                let case = format!(
                    "{package:?}, {protection:?}, {:#x} cleared of {value:#x}",
                    value & cleared
                );
                if !step.is_ok_and(|step| step.complete) {
                    assert_eq!(client.sizes().unwrap_err(), Error::NotEstablished, "{case}");
                } else {
                    let granted = client.attributes();
                    assert!(granted.integrity, "{case}");
                    if protection == Protection::IntegrityAndPrivacy {
                        assert!(granted.privacy, "{case}");
                        let wrapped = client.wrap(b"a secret body").unwrap();
                        assert!(!wrapped.windows(6).any(|w| w == b"secret"), "{case}");
                    }
                }
            }
        }
    }
}

#[test]
fn errors_say_what_failed() {
    let mut client = Context::new(
        Identity::CurrentUser,
        Package::Ntlm,
        "host/localhost",
        Options::default(),
    )
    .unwrap();
    assert_eq!(client.sizes().unwrap_err(), Error::NotEstablished);
    assert_eq!(client.wrap(b"early").unwrap_err(), Error::NotEstablished);
    client.step(None).unwrap();
    assert_eq!(client.session_key().unwrap_err(), Error::NotEstablished);
    let error = client.step(Some(b"no token at all")).unwrap_err();
    assert_eq!(error.status(), Some(SEC_E_INVALID_TOKEN));
    assert!(
        error
            .to_string()
            .starts_with("InitializeSecurityContextW failed with 0x80090308: "),
        "{error}"
    );
}

/// Windows fails some of these logins, in their second step, unless the credentials are acquired outside of the first ones.
#[test]
fn an_account_logs_in_while_its_credentials_are_acquired() {
    // The server only makes the challenge: the account does not exist.
    let start = |package, password| {
        let identity = Identity::account("nobody-of-this-machine", Some("."), password);
        Context::new(identity, package, "host/localhost", Options::default()).unwrap()
    };
    let challenge = |name| {
        let mut server = Server::new(name, false);
        let package = if name == "NTLM" {
            Package::Ntlm
        } else {
            Package::Negotiate
        };
        let negotiate = start(package, "one").step(None).unwrap();
        server.accept(&negotiate.token).unwrap().0
    };
    let cases = [
        (Package::Ntlm, challenge("NTLM"), Package::Ntlm, "another"),
        (Package::Negotiate, challenge("Negotiate"), Package::Ntlm, "one"),
    ];
    for (package, challenge, other_package, other_password) in &cases {
        let _shared = start(*package, "one");
        let done = AtomicBool::new(false);
        let failures = std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    for _ in 0..20_000 {
                        if done.load(Ordering::Relaxed) {
                            break;
                        }
                        drop(start(*other_package, other_password));
                    }
                });
            }
            let logins: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        (0..250)
                            .filter_map(|_| {
                                let mut client = start(*package, "one");
                                client.step(None).unwrap();
                                client.step(Some(challenge)).err()
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let failures: Vec<_> = logins.into_iter().flat_map(|t| t.join().unwrap()).collect();
            done.store(true, Ordering::Relaxed);
            failures
        });
        assert!(
            failures.is_empty(),
            "{package:?}: {} failed: {:?}",
            failures.len(),
            failures.first()
        );
    }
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

/// Runs `f` as the user of the process, whom the thread may only identify.
fn as_identified<T>(f: impl FnOnce() -> T) -> T {
    let (mut process, mut token): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: no arguments; a pseudo handle, which needs no closing.
    let this = unsafe { GetCurrentProcess() };
    // SAFETY: a pseudo handle, and a valid out pointer.
    let opened = unsafe { OpenProcessToken(this, TOKEN_DUPLICATE | TOKEN_QUERY, &mut process) };
    assert_ne!(opened, 0);
    // SAFETY: the call succeeded: nobody else has the handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    // SAFETY: an open token, and a valid out pointer.
    let duplicated = unsafe {
        DuplicateTokenEx(
            process.as_raw_handle(),
            TOKEN_QUERY | TOKEN_IMPERSONATE,
            ptr::null(),
            SecurityIdentification,
            TokenImpersonation,
            &mut token,
        )
    };
    assert_ne!(duplicated, 0);
    // SAFETY: the call succeeded: nobody else has the handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // SAFETY: a null thread is the calling one, and the token is open.
    assert_ne!(unsafe { SetThreadToken(ptr::null(), token.as_raw_handle()) }, 0);
    let result = f();
    // SAFETY: no arguments.
    assert_ne!(unsafe { RevertToSelf() }, 0);
    result
}

#[test]
fn an_account_does_not_depend_on_whom_the_thread_impersonates() {
    for (package, name) in [(Package::Ntlm, "NTLM"), (Package::Negotiate, "Negotiate")] {
        let mut server = Server::new(name, false);
        // Nobody shares the credentials: they are acquired under the impersonation.
        let first = |user| {
            let identity = Identity::account(user, Some("."), "not a password");
            let mut client = Context::new(identity, package, "host/localhost", Options::default())?;
            client.step(None).map(|step| (client, step.token))
        };
        let anonymous = as_anonymous(|| first("nobody-of-the-anonymous"));
        let identified = as_identified(|| first("nobody-of-the-identified"));
        for (what, result) in [("anonymous", anonymous), ("identified", identified)] {
            let (mut client, token) = result.unwrap_or_else(|e| panic!("{name}, {what}: {e}"));
            let (challenge, _) = server.accept(&token).unwrap();
            let step = || client.step(Some(&challenge));
            let step = if what == "anonymous" {
                as_anonymous(step)
            } else {
                as_identified(step)
            };
            assert!(step.unwrap().complete, "{name}, {what}");
            server = Server::new(name, false);
        }
    }
}

/// Whether or not others share the credentials of the user.
#[test]
fn a_thread_that_may_only_identify_its_user_is_refused() {
    let user = CurrentUser::new().unwrap();
    for package in [Package::Ntlm, Package::Negotiate] {
        let start = |identity: Identity<'_>| Context::new(identity, package, "host/localhost", Options::default());
        let refused = || {
            as_identified(|| {
                let identified = CurrentUser::new().unwrap();
                assert_ne!(identified, user);
                for identity in [Identity::CurrentUser, Identity::User(&identified)] {
                    assert_eq!(start(identity).unwrap_err(), Error::IdentificationOnly);
                }
            });
        };
        refused();
        let _shared = start(Identity::CurrentUser).unwrap();
        refused();
    }

    // It may still log in as a user whom another thread gave it.
    as_identified(|| {
        drop(
            Context::new(
                Identity::User(&user),
                Package::Ntlm,
                "host/localhost",
                Options::default(),
            )
            .unwrap(),
        );
        {
            let _impersonation = user.impersonate().unwrap();
            assert_eq!(CurrentUser::new().unwrap(), user);
        }
        assert_ne!(CurrentUser::new().unwrap(), user);
    });
    assert_eq!(CurrentUser::new().unwrap(), user);
}

#[test]
fn negotiate_offers_kerberos_and_ntlm_only() {
    // 1.3.6.1.4.1.311.2.2.30, in DER.
    const NEGOEX: &[u8] = b"\x2B\x06\x01\x04\x01\x82\x37\x02\x02\x1E";
    for identity in [
        Identity::CurrentUser,
        Identity::account("nobody-of-this-machine", Some("."), "not a password"),
        Identity::account("nobody@example.com", None, "not a password"),
    ] {
        let mut client = Context::new(identity, Package::Negotiate, "host/localhost", Options::default()).unwrap();
        let token = client.step(None).unwrap().token;
        assert!(!token.windows(NEGOEX.len()).any(|w| w == NEGOEX), "{identity:?}");
    }
}

/// Acquires NTLM credentials of an account, as others in the process do: without waiting for the logins of this crate.
fn acquire_elsewhere(user: &str) {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    let len = |s: &[u16]| u32::try_from(s.len() - 1).unwrap();
    let (package, mut user, mut domain, mut password) = (wide("NTLM"), wide(user), wide("."), wide("another"));
    let identity = SEC_WINNT_AUTH_IDENTITY_W {
        User: user.as_mut_ptr(),
        UserLength: len(&user),
        Domain: domain.as_mut_ptr(),
        DomainLength: len(&domain),
        Password: password.as_mut_ptr(),
        PasswordLength: len(&password),
        Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
    };
    let (mut handle, mut expiry) = (SecHandle::default(), 0);
    // SAFETY: NUL-terminated strings of the lengths given, and valid out pointers.
    let status = unsafe {
        AcquireCredentialsHandleW(
            ptr::null(),
            package.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            ptr::null(),
            ptr::from_ref(&identity).cast(),
            None,
            ptr::null(),
            &mut handle,
            &mut expiry,
        )
    };
    assert_eq!(status, SEC_E_OK, "{status:#x}");
    // SAFETY: freed once.
    unsafe { FreeCredentialsHandle(&handle) };
}

/// Such acquisitions make logins fail, and break the shared handle for as long as it is open. Once they end, so do the failures.
#[test]
fn an_account_recovers_from_acquisitions_elsewhere() {
    const USER: &str = "nobody-who-recovers";
    let start = || {
        let identity = Identity::account(USER, Some("."), "one");
        let mut client = Context::new(identity, Package::Ntlm, "host/localhost", Options::default()).unwrap();
        client.step(None).unwrap();
        client
    };
    let (challenge, _) = {
        let identity = Identity::account("nobody-of-this-machine", Some("."), "one");
        let mut client = Context::new(identity, Package::Ntlm, "host/localhost", Options::default()).unwrap();
        Server::new("NTLM", false)
            .accept(&client.step(None).unwrap().token)
            .unwrap()
    };
    let log_in = || start().step(Some(&challenge)).is_ok();
    for round in 0..3 {
        let open = start();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..20_000 {
                        if done.load(Ordering::Relaxed) {
                            break;
                        }
                        acquire_elsewhere(USER);
                    }
                });
            }
            let logins: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| (0..150).filter(|_| !log_in()).count()))
                .collect();
            for login in logins {
                login.join().unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });
        // The first one may still have the broken handle, and gives it up.
        log_in();
        let failures = (0..20).filter(|_| !log_in()).count();
        assert_eq!(failures, 0, "of 20, round {round}");
        drop(open);
    }
}
