//! Logins against Windows' own server side, in this process: no network, and no domain.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)]
#![expect(unsafe_code, reason = "calls into secur32.dll")]

use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use system_sspi::{Buffer, Context, CurrentUser, Error, Identity, Options, Package, Protection};
use tracing as _;
use windows_sys::Win32::Foundation::{SEC_E_INVALID_TOKEN, SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows_sys::Win32::Security::Authentication::Identity::{
    ASC_REQ_ALLOCATE_MEMORY, ASC_REQ_CONFIDENTIALITY, ASC_REQ_INTEGRITY, ASC_REQ_REPLAY_DETECT,
    ASC_REQ_SEQUENCE_DETECT, ASC_REQ_USE_DCE_STYLE, AcceptSecurityContext, AcquireCredentialsHandleW, DecryptMessage,
    DeleteSecurityContext, EncryptMessage, FreeContextBuffer, FreeCredentialsHandle, MakeSignature,
    QueryContextAttributesW, SECBUFFER_DATA, SECBUFFER_READONLY_WITH_CHECKSUM, SECBUFFER_TOKEN, SECBUFFER_VERSION,
    SECPKG_ATTR_SESSION_KEY, SECPKG_CRED_INBOUND, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
    SecPkgContext_SessionKey, VerifySignature,
};
use windows_sys::Win32::Security::Credentials::SecHandle;

fn describe(buffers: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: u32::try_from(buffers.len()).unwrap(),
        pBuffers: buffers.as_mut_ptr(),
    }
}

fn buffer(ty: u32, bytes: &mut [u8]) -> SecBuffer {
    SecBuffer {
        cbBuffer: u32::try_from(bytes.len()).unwrap(),
        BufferType: ty,
        pvBuffer: bytes.as_mut_ptr().cast(),
    }
}

/// The server, as the user of the process.
struct Server {
    credentials: SecHandle,
    context: Option<SecHandle>,
    dce_style: bool,
}

impl Server {
    fn new(package: &str, dce_style: bool) -> Self {
        let package: Vec<u16> = package.encode_utf16().chain([0]).collect();
        let mut credentials = SecHandle::default();
        let mut expiry = 0;
        // SAFETY: a NUL-terminated package, and valid out pointers.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_INBOUND,
                ptr::null(),
                ptr::null(),
                None,
                ptr::null(),
                &mut credentials,
                &mut expiry,
            )
        };
        assert_eq!(status, SEC_E_OK, "{status:#x}");
        Self {
            credentials,
            context: None,
            dce_style,
        }
    }

    /// The answer, and whether the client is logged in; or the status.
    fn accept(&mut self, token: &[u8]) -> Result<(Vec<u8>, bool), i32> {
        let mut token = token.to_vec();
        let mut input = [buffer(SECBUFFER_TOKEN, &mut token)];
        let input = describe(&mut input);
        let mut output = [buffer(SECBUFFER_TOKEN, &mut [])];
        output[0].pvBuffer = ptr::null_mut();
        let mut output_desc = describe(&mut output);
        let mut handle = self.context.unwrap_or_default();
        let (mut attributes, mut expiry) = (0, 0);
        let mut flags = ASC_REQ_ALLOCATE_MEMORY
            | ASC_REQ_INTEGRITY
            | ASC_REQ_CONFIDENTIALITY
            | ASC_REQ_SEQUENCE_DETECT
            | ASC_REQ_REPLAY_DETECT;
        if self.dce_style {
            flags |= ASC_REQ_USE_DCE_STYLE;
        }
        // SAFETY: valid handles, and buffers alive for the call.
        let status = unsafe {
            AcceptSecurityContext(
                &self.credentials,
                self.context.as_ref().map_or(ptr::null(), ptr::from_ref),
                &input,
                flags,
                SECURITY_NATIVE_DREP,
                &mut handle,
                &mut output_desc,
                &mut attributes,
                &mut expiry,
            )
        };
        if status < 0 {
            return Err(status);
        }
        self.context = Some(handle);
        let answer = if output[0].pvBuffer.is_null() {
            Vec::new()
        } else {
            let len = usize::try_from(output[0].cbBuffer).unwrap();
            // SAFETY: SSPI allocated that many bytes.
            let answer = unsafe { core::slice::from_raw_parts(output[0].pvBuffer.cast::<u8>(), len) }.to_vec();
            // SAFETY: freed once.
            unsafe { FreeContextBuffer(output[0].pvBuffer) };
            answer
        };
        assert!(status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED, "{status:#x}");
        Ok((answer, status == SEC_E_OK))
    }

    fn session_key(&self) -> Vec<u8> {
        let mut key = SecPkgContext_SessionKey {
            SessionKeyLength: 0,
            SessionKey: ptr::null_mut(),
        };
        let context = self.context.unwrap();
        // SAFETY: the structure of this attribute.
        let status =
            unsafe { QueryContextAttributesW(&context, SECPKG_ATTR_SESSION_KEY, ptr::from_mut(&mut key).cast()) };
        assert_eq!(status, SEC_E_OK, "{status:#x}");
        let len = usize::try_from(key.SessionKeyLength).unwrap();
        // SAFETY: SSPI allocated that many bytes.
        let bytes = unsafe { core::slice::from_raw_parts(key.SessionKey, len) }.to_vec();
        // SAFETY: freed once.
        unsafe { FreeContextBuffer(key.SessionKey.cast()) };
        bytes
    }

    /// Verifies a message of a header and a body, and decrypts the body.
    fn receive(&self, header: &mut [u8], body: &mut [u8], token: &mut [u8], seal: bool) -> i32 {
        let context = self.context.unwrap();
        let mut buffers = [
            buffer(SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, header),
            buffer(SECBUFFER_DATA, body),
            buffer(SECBUFFER_TOKEN, token),
        ];
        let message = describe(&mut buffers);
        let mut qop = 0;
        if seal {
            // SAFETY: a valid context and buffers.
            unsafe { DecryptMessage(&context, &message, 0, &mut qop) }
        } else {
            // SAFETY: a valid context and buffers.
            unsafe { VerifySignature(&context, &message, 0, &mut qop) }
        }
    }

    fn send(&self, header: &mut [u8], body: &mut [u8], token: &mut [u8], seal: bool) {
        let context = self.context.unwrap();
        let mut buffers = [
            buffer(SECBUFFER_DATA | SECBUFFER_READONLY_WITH_CHECKSUM, header),
            buffer(SECBUFFER_DATA, body),
            buffer(SECBUFFER_TOKEN, token),
        ];
        let message = describe(&mut buffers);
        let status = if seal {
            // SAFETY: a valid context and buffers.
            unsafe { EncryptMessage(&context, 0, &message, 0) }
        } else {
            // SAFETY: a valid context and buffers.
            unsafe { MakeSignature(&context, 0, &message, 0) }
        };
        assert_eq!(status, SEC_E_OK, "{status:#x}");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(context) = self.context {
            // SAFETY: deleted once.
            unsafe { DeleteSecurityContext(&context) };
        }
        // SAFETY: freed once, after its context.
        unsafe { FreeCredentialsHandle(&self.credentials) };
    }
}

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
