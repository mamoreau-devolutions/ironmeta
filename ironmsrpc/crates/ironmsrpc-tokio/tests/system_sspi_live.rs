//! Windows' own SSPI against a Windows server, with the account of the tests, and as a current user who has it.
//!
//! `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` name the server and an
//! administrator; without them the tests do nothing. The server's name must be its full one: Windows finds the KDC with it.
//! `IRONMSRPC_TEST_RPC_PROXY` names an RPC over HTTP proxy, over plain HTTP.
//!
//! For the current user, the test runs this program again as `runas /netonly` would: the user of this computer, with the
//! account for the network.

#![cfg(all(windows, feature = "smb"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![expect(unsafe_code, reason = "starts a process with other credentials for the network")]

use core::ptr;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::Arc;

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::IID_IUNKNOWN;
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig, Binder, Credentials, SspiBackend};
use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::http::{HttpTransport, ProxyAuth, ProxyOptions, TcpProxyConnector};
use ironmsrpc_tokio::pdu::{AuthLevel, SyntaxId};
use ironmsrpc_tokio::{RpcClient, default_network_client, epm, smb, smb_credentials, sspi_binder};
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    LOGON_NETCREDENTIALS_ONLY, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

/// Set for the process of the current user.
const AS_CURRENT_USER: &str = "IRONMSRPC_TEST_AS_CURRENT_USER";

/// The service control manager, which every Windows has.
const SVCCTL: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x367A_BB81,
        0x9844,
        0x35F1,
        [0xAD, 0x32, 0x98, 0xF0, 0x38, 0x00, 0x10, 0x03],
    ),
    2,
    0,
);
const CLSID_WBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0x8BC3_F05E,
    0xD86B,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
const IID_IWBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0xF309_AD18,
    0xD86A,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

struct Lab {
    server: String,
    account: Credentials,
}

impl Lab {
    fn from_env() -> Option<Self> {
        let server = env("IRONMSRPC_TEST_SERVER")?;
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let account = if env(AS_CURRENT_USER).is_some() {
            Credentials::current_user()
        } else {
            Credentials::new(env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?)
                .with_backend(SspiBackend::System)
        };
        Some(Self { server, account })
    }

    /// The name of the account, and the DNS name of the domain, which is that of the server.
    fn user(&self) -> (&str, &str) {
        let (_, user) = self.account.username.split_once('\\').expect("DOMAIN\\user");
        let (_, domain) = self.server.split_once('.').expect("the full name of the server");
        (user, domain)
    }

    fn cases(&self) -> Vec<(String, Credentials)> {
        let mut cases = Vec::new();
        let mut account = self.account.clone();
        if !account.is_current_user() {
            // Outside of the domain, Windows finds no KDC for its short name: NTLM then.
            cases.push((
                String::from("the short domain name"),
                account.clone().with_package(AuthPackage::Negotiate),
            ));
            let (user, domain) = self.user();
            account.username = format!("{user}@{domain}");
        }
        for package in [AuthPackage::Ntlm, AuthPackage::Negotiate, AuthPackage::Kerberos] {
            cases.push((format!("{package:?}"), account.clone().with_package(package)));
        }
        cases
    }

    fn spn(&self) -> String {
        format!("host/{}", self.server)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn over_tcp_at_every_level() {
    let Some(lab) = Lab::from_env() else { return };
    for (name, credentials) in lab.cases() {
        for (level, header_signing) in [
            (AuthLevel::CONNECT, true),
            (AuthLevel::PKT_INTEGRITY, true),
            (AuthLevel::PKT_INTEGRITY, false),
            (AuthLevel::PKT_PRIVACY, true),
            (AuthLevel::PKT_PRIVACY, false),
        ] {
            let name = format!("{name}, {level:?}, header signing {header_signing}");
            let mut config = BindConfig::new(vec![epm::EPM]).with_auth_level(level);
            config.header_signing = header_signing;
            let binder = sspi_binder(config, &credentials, &lab.spn()).unwrap();
            let rpc = RpcClient::connect_tcp(&lab.server, epm::EPM_PORT, binder)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            for _ in 0..3 {
                let port = epm::map_tcp_with(&rpc, SVCCTL).await;
                assert_ne!(port.unwrap_or_else(|e| panic!("{name}: {e}")), 0);
            }
            rpc.close().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn over_a_named_pipe() {
    let Some(lab) = Lab::from_env() else { return };
    for (name, credentials) in lab.cases() {
        let client = smb::Client::connect((lab.server.as_str(), 445), &lab.server, smb::ClientConfig::default())
            .await
            .unwrap();
        let session = client
            .authenticate(&smb_credentials(&credentials).unwrap())
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let ipc = session.tree_connect("IPC$").await.unwrap();
        let binder = Binder::new(BindConfig::new(vec![epm::EPM])).unwrap();
        let rpc = RpcClient::connect_pipe(&ipc, "epmapper", binder).await.unwrap();
        assert_ne!(epm::map_tcp_with(&rpc, SVCCTL).await.unwrap(), 0);
        rpc.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dcom_activation() {
    let Some(lab) = Lab::from_env() else { return };
    for (name, credentials) in lab.cases() {
        let client = DcomClient::new(&lab.server, credentials);
        let object = client
            .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        object
            .query_interface(IID_IUNKNOWN)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn through_an_rpc_proxy() {
    let Some(lab) = Lab::from_env() else { return };
    let Some(proxy) = env("IRONMSRPC_TEST_RPC_PROXY") else {
        return;
    };
    for (name, credentials) in lab.cases() {
        let mut options = ProxyOptions::new(proxy.clone(), lab.server.clone(), 593);
        options.auth = Some(ProxyAuth::with_credentials(
            credentials.clone(),
            format!("HTTP/{proxy}"),
            default_network_client(),
        ));
        let connector = Arc::new(TcpProxyConnector::new(proxy.clone(), 80));
        let transport = HttpTransport::connect_proxy(connector, &options)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let binder = sspi_binder(BindConfig::new(vec![epm::EPM]), &credentials, &lab.spn()).unwrap();
        let rpc = RpcClient::bind(transport, binder)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_ne!(epm::map_tcp_with(&rpc, SVCCTL).await.unwrap(), 0);
        rpc.close().await.unwrap();
    }
}

#[tokio::test]
async fn a_wrong_password() {
    let Some(mut lab) = Lab::from_env() else { return };
    if lab.account.is_current_user() {
        return;
    }
    lab.account.username = format!("{}-nobody", lab.account.username);
    lab.account.password = String::from("not a password");
    for package in [AuthPackage::Ntlm, AuthPackage::Kerberos] {
        let binder = sspi_binder(
            BindConfig::new(vec![epm::EPM]),
            &lab.account.clone().with_package(package),
            &lab.spn(),
        );
        let refused = async {
            let rpc = RpcClient::connect_tcp(&lab.server, epm::EPM_PORT, binder?).await?;
            epm::map_tcp_with(&rpc, SVCCTL).await
        };
        assert!(refused.await.is_err(), "{package:?}");
    }
}

/// Runs the other tests in a process of the user of this one, whose network credentials are the account.
#[test]
fn as_the_current_user() {
    let Some(lab) = Lab::from_env() else { return };
    if lab.account.is_current_user() {
        return;
    }
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (user, domain) = lab.user();
    let (user, domain, password) = (wide(user), wide(domain), wide(&lab.account.password));
    let program = std::env::current_exe().unwrap();
    let mut command = wide(&format!("\"{}\" --test-threads 1", program.display()));
    // As this one, without the account.
    let variables = std::env::vars_os()
        .filter(|(name, _)| !name.to_string_lossy().starts_with("IRONMSRPC_TEST_USER"))
        .filter(|(_, value)| !value.to_string_lossy().contains(&lab.account.password))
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
            password.as_ptr(),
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
