//! `gssapi-with-mic` through Windows' own SSPI against a real OpenSSH server, with the account of the tests and as a
//! current user who has it.
//!
//! Skipped unless `IRONSSH_TEST_SERVER`, `RDP_USERNAME` (`DOMAIN\user`), `RDP_PASSWORD`, `IRONSSH_TEST_KERBEROS_HOST`
//! and `IRONSSH_TEST_KERBEROS_REALM` (the DNS name of the domain) are set, as for `live.rs`.
//!
//! For the current user, the test runs this program again as `runas /netonly` would: the user of this computer, with the
//! account for the network.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]
#![expect(unsafe_code, reason = "starts a process with other credentials for the network")]

mod common;

use core::ptr;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use ironssh_tokio::proxy::Upstream;
use ironssh_tokio::{AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, KerberosSettings, SspiBackend};
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    LOGON_NETCREDENTIALS_ONLY, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

/// Set for the process of the current user.
const AS_CURRENT_USER: &str = "IRONSSH_TEST_AS_CURRENT_USER";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

struct Lab {
    /// `host:port`.
    server: String,
    username: String,
    /// The account part of `username`.
    account: String,
    realm: String,
    host: String,
    /// `None` in the process of the current user.
    password: Option<String>,
}

impl Lab {
    fn from_env() -> Option<Self> {
        let server = env("IRONSSH_TEST_SERVER")?;
        let username = env("RDP_USERNAME")?;
        let password = env("RDP_PASSWORD");
        if password.is_none() && env(AS_CURRENT_USER).is_none() {
            return None;
        }
        Some(Self {
            server: if server.contains(':') {
                server
            } else {
                format!("{server}:22")
            },
            account: username
                .rsplit_once('\\')
                .map_or(username.as_str(), |(_, user)| user)
                .to_owned(),
            username,
            realm: env("IRONSSH_TEST_KERBEROS_REALM")?,
            host: env("IRONSSH_TEST_KERBEROS_HOST")?,
            password,
        })
    }

    fn settings(&self) -> KerberosSettings {
        match &self.password {
            Some(password) => KerberosSettings {
                backend: SspiBackend::System,
                ..KerberosSettings::new(
                    format!("{}@{}", self.account, self.realm),
                    password.clone(),
                    self.host.clone(),
                )
            },
            // `Auto`, which is Windows for it.
            None => KerberosSettings::current_user(self.host.clone()).unwrap(),
        }
    }

    /// Kerberos only.
    fn config(&self, settings: KerberosSettings) -> Config {
        let credentials = Credentials {
            password: None,
            ..Credentials::password(self.username.clone(), "")
        };
        let mut config = Config::new(credentials, HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
        config.kerberos = Some(settings);
        config
    }

    async fn check(&self, client: &Client) {
        let output = client.exec("whoami").await.unwrap();
        let name = String::from_utf8_lossy(&output.stdout).to_lowercase();
        assert!(name.contains(&self.account.to_lowercase()), "another user");
    }
}

/// Several connections with one configuration, as an application that connects again makes, and one through another.
#[tokio::test(flavor = "multi_thread")]
async fn again_and_through_a_jump_host() {
    let Some(lab) = Lab::from_env() else { return };
    let config = lab.config(lab.settings());
    for _ in 0..2 {
        let client = Client::connect(&lab.server, config.clone()).await.unwrap();
        lab.check(&client).await;
        client.disconnect().await.unwrap();
    }
    let (_, port) = lab.server.rsplit_once(':').unwrap();
    let jump = Client::connect(&lab.server, config.clone()).await.unwrap();
    let inner = jump
        .connect_via("localhost", port.parse().unwrap(), config)
        .await
        .unwrap();
    lab.check(&inner).await;
}

/// At the same time: Windows breaks a login when another of the same account begins.
#[tokio::test(flavor = "multi_thread")]
async fn at_once() {
    let Some(lab) = Lab::from_env() else { return };
    let config = lab.config(lab.settings());
    let logins: Vec<_> = (0..4)
        .map(|_| {
            let (server, config) = (lab.server.clone(), config.clone());
            tokio::spawn(async move { Client::connect(&server, config).await })
        })
        .collect();
    for login in logins {
        lab.check(&login.await.unwrap().unwrap()).await;
    }
}

/// The server may not be trusted for it: the login succeeds all the same.
#[tokio::test(flavor = "multi_thread")]
async fn asking_for_delegation() {
    let Some(lab) = Lab::from_env() else { return };
    let settings = KerberosSettings {
        delegate: true,
        ..lab.settings()
    };
    let client = Client::connect(&lab.server, lab.config(settings)).await.unwrap();
    lab.check(&client).await;
}

/// The login of the proxy to the server.
#[tokio::test(flavor = "multi_thread")]
async fn from_the_proxy() {
    let Some(lab) = Lab::from_env() else { return };
    let (server, config) = (lab.server.clone(), lab.config(lab.settings()));
    let upstream = move || {
        let tcp = std::net::TcpStream::connect(&server).ok()?;
        tcp.set_nonblocking(true).ok()?;
        let stream = tokio::net::TcpStream::from_std(tcp).ok()?;
        Some(Upstream::new(Box::new(stream), config.clone()))
    };
    let alice = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    let (client, log) = common::connect_through_proxy_to(alice, Box::new(upstream), None).await;
    let client = client.unwrap_or_else(|e| panic!("{e}: {:?}", log.lock().unwrap().upstream_failures));
    lab.check(&client).await;
}

/// Of an account that does not exist, so that none is locked out.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_account() {
    let Some(lab) = Lab::from_env() else { return };
    if lab.password.is_none() {
        return;
    }
    let settings = KerberosSettings {
        principal: format!("nobody-{}@{}", std::process::id(), lab.realm),
        ..lab.settings()
    };
    let Err(error) = Client::connect(&lab.server, lab.config(settings)).await else {
        panic!("nobody logged in");
    };
    assert!(error.to_string().contains("InitializeSecurityContext"), "{error}");
}

/// Runs the other tests in a process of the user of this one, whose credentials for the network are the account.
#[test]
fn as_the_current_user() {
    let Some(lab) = Lab::from_env() else { return };
    let Some(password) = &lab.password else { return };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (user, domain, wide_password) = (wide(&lab.account), wide(&lab.realm), wide(password));
    let program = std::env::current_exe().unwrap();
    let mut command = wide(&format!("\"{}\" --test-threads 1", program.display()));
    // As this one, without the password.
    let variables = std::env::vars_os()
        .filter(|(_, value)| !value.to_string_lossy().contains(password))
        .chain([(AS_CURRENT_USER.into(), "1".into())]);
    let mut environment: Vec<u16> = Vec::new();
    for (name, value) in variables {
        environment.extend(wide(&format!("{}={}", name.to_string_lossy(), value.to_string_lossy())));
    }
    environment.push(0);
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap(),
        ..STARTUPINFOW::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: NUL-terminated strings, an environment that two NULs end, and structures alive for the call.
    let started = unsafe {
        CreateProcessWithLogonW(
            user.as_ptr(),
            domain.as_ptr(),
            wide_password.as_ptr(),
            LOGON_NETCREDENTIALS_ONLY,
            ptr::null(),
            command.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            environment.as_ptr().cast(),
            ptr::null(),
            &startup,
            &mut process,
        )
    };
    assert_ne!(started, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the call succeeded, so the handle is open, and nobody else has it.
    let _thread = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
    // SAFETY: as above.
    let process = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    // SAFETY: an open process.
    let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), 120_000) };
    if waited != WAIT_OBJECT_0 {
        // SAFETY: an open process, which this test started.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    }
    let mut code = 0;
    // SAFETY: an open process.
    unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
    assert_eq!((waited, code), (WAIT_OBJECT_0, 0), "the tests of the current user");
}
