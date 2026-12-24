//! Windows' own SSPI: against the test servers with their account, and against a Windows server with the account of the live
//! tests and as a current user who has it.
//!
//! `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER` (`DOMAIN\user`) and `IRONWMI_TEST_PASSWORD` name the server and an
//! administrator; without them the live tests do nothing. The server's name must be its full one: Windows finds the KDC with it.
//!
//! For the current user, a test runs this program again as `runas /netonly` would: the user of this computer, with the
//! account for the network.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_tokio::{Credentials, SspiBackend, WinRmConnector};

#[cfg(not(windows))]
#[tokio::test]
async fn only_windows_has_it() {
    use ironwmi_tokio::{DcomClient, WmiClient, connector::Login};

    let credentials = Credentials::new("alice", "s3cret!").with_backend(SspiBackend::System);
    let error = WinRmConnector::http("127.0.0.1:1", credentials.clone())
        .connect("root\\cimv2")
        .await
        .expect_err("no such library");
    // Nobody listens there, which may be found out first.
    assert!(ironwmi_tokio::WmiQueryClient::is_unavailable(&error) || error.to_string().contains("only Windows"));
    let dcom = DcomClient::new("127.0.0.1", credentials);
    assert!(WmiClient::connect_with(dcom, Login::new("root\\cimv2")).await.is_err());
}

#[cfg(windows)]
mod windows {
    #![expect(unsafe_code, reason = "starts a process with other credentials for the network")]

    use core::ptr;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::sync::Arc;

    use ironwmi_server::wsman::{Instance, Value};
    use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};
    use ironwmi_tokio::wmio::CimValue;
    use ironwmi_tokio::{AuthPackage, DcomClient, Timeouts, WmiQueryClient, WmiTransport};
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
        LOGON_NETCREDENTIALS_ONLY, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
    };

    use super::*;

    const NAMESPACE: &str = "root\\cimv2";
    const QUERY: &str = "SELECT * FROM Win32_OperatingSystem";

    /// Set for the process of the current user.
    const AS_CURRENT_USER: &str = "IRONWMI_TEST_AS_CURRENT_USER";

    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|s| !s.is_empty())
    }

    /// The server, and the account or the current user.
    fn lab() -> Option<(String, Credentials)> {
        let server = env("IRONWMI_TEST_SERVER")?;
        let credentials = if env(AS_CURRENT_USER).is_some() {
            Credentials::current_user()
        } else {
            Credentials::new(env("IRONWMI_TEST_USER")?, env("IRONWMI_TEST_PASSWORD")?).with_backend(SspiBackend::System)
        };
        Some((server, credentials))
    }

    /// Outside of the domain, Windows finds no KDC for its short name.
    fn with_the_dns_name(server: &str, account: &Credentials) -> Credentials {
        let mut account = account.clone();
        if let (Some((_, user)), Some((_, domain))) = (account.username.split_once('\\'), server.split_once('.')) {
            account.username = format!("{user}@{domain}");
        }
        account
    }

    /// Both transports, so that a failure of the first does not go to the second.
    async fn query(winrm: WinRmConnector, dcom: DcomClient, transport: WmiTransport) -> ironwmi_tokio::Result<()> {
        let is_dcom = transport == WmiTransport::Dcom;
        let mut client = if is_dcom {
            let nobody = WinRmConnector::http("127.0.0.1:1", Credentials::new("a", "b"));
            WmiQueryClient::connect_if(nobody, dcom, NAMESPACE, Timeouts::default(), |_| true).await?
        } else {
            WmiQueryClient::connect_if(winrm, dcom, NAMESPACE, Timeouts::default(), |_| false).await?
        };
        assert_eq!(client.transport(), transport);
        for _ in 0..3 {
            let rows = client.query(QUERY).await?;
            assert!(rows[0].get("Caption").and_then(CimValue::as_str).is_some());
        }
        client.close().await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_test_servers() {
        if env(AS_CURRENT_USER).is_some() {
            return;
        }
        let repository = || {
            let mut repository = Repository::new();
            let system = Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("x".repeat(100_000)));
            let class =
                r#"<CLASS NAME="Win32_OperatingSystem"><PROPERTY NAME="Caption" TYPE="string"></PROPERTY></CLASS>"#;
            repository.add_class(NAMESPACE, class).unwrap();
            repository.add(NAMESPACE, system);
            repository
        };
        let config = || ServerConfig::with_user("alice", "s3cret!");
        let winrm = WinRmServer::start(config(), repository()).await.unwrap();
        let dcom = WmiDcomServer::start(config(), repository()).await.unwrap();
        for package in [AuthPackage::Ntlm, AuthPackage::Negotiate] {
            for (password, is_right) in [("s3cret!", true), ("other", false)] {
                let credentials = Credentials::new("alice", password)
                    .with_package(package)
                    .with_backend(SspiBackend::System);
                for transport in [WmiTransport::WinRm, WmiTransport::Dcom] {
                    let result = query(
                        WinRmConnector::http(&winrm.address().to_string(), credentials.clone()),
                        DcomClient::new("127.0.0.1", credentials.clone()).with_connector(dcom.connector()),
                        transport,
                    )
                    .await;
                    assert_eq!(result.is_ok(), is_right, "{package:?} {transport:?}: {result:?}");
                    if let Err(error) = result {
                        assert!(!WmiQueryClient::is_unavailable(&error), "{error}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn what_it_cannot_do() {
        for (credentials, message) in [
            (
                Credentials::current_user().with_kdc_url("tcp://dc.example.com:88"),
                "its URL is not https://",
            ),
            (Credentials::new("", ""), "needs a user name"),
        ] {
            let server = WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), Repository::new());
            let server = server.await.unwrap();
            let connector = WinRmConnector::http(&server.address().to_string(), credentials);
            let error = connector.connect(NAMESPACE).await.expect_err("refused");
            assert!(error.to_string().contains(message), "{error}");
            assert!(!WmiQueryClient::is_unavailable(&error), "{error}");
        }
    }

    /// The machine trusts no certificate of this one, so its first message is all there is.
    #[tokio::test(flavor = "multi_thread")]
    async fn windows_asks_the_kdc_proxy() {
        const TLS_HANDSHAKE: u8 = 22;
        let config = || ServerConfig::with_user("alice", "s3cret!");
        let winrm = WinRmServer::start(config(), Repository::new()).await.unwrap();
        let dcom = WmiDcomServer::start(config(), Repository::new()).await.unwrap();
        for transport in [WmiTransport::WinRm, WmiTransport::Dcom] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let first_byte = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::io::AsyncReadExt::read_u8(&mut stream).await.unwrap()
            });
            // A realm that nobody asked for yet, as Windows remembers what became of it.
            let user = format!("alice@r{}-{port}.example.com", std::process::id());
            let credentials = Credentials::new(user, "s3cret!")
                .with_package(AuthPackage::Kerberos)
                .with_backend(SspiBackend::System)
                .with_kdc_url(format!("https://127.0.0.1:{port}/KdcProxy"));
            // Windows asks for no ticket when the server has an address only.
            let result = query(
                WinRmConnector::http(&winrm.address().to_string(), credentials.clone())
                    .with_spn("HTTP/server.example.com"),
                DcomClient::new("server.example.com", credentials).with_connector(dcom.connector()),
                transport,
            );
            assert!(result.await.is_err(), "{transport:?}");
            let asked = tokio::time::timeout(core::time::Duration::from_secs(30), first_byte).await;
            assert_eq!(
                asked.expect("the proxy is asked").unwrap(),
                TLS_HANDSHAKE,
                "{transport:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_windows_server() {
        let Some((server, account)) = lab() else { return };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        tls.dangerous().set_certificate_verifier(Arc::new(AnyCertificate));
        let tls = Arc::new(tls);
        let named = with_the_dns_name(&server, &account);
        for credentials in [
            account.with_package(AuthPackage::Negotiate),
            named.clone().with_package(AuthPackage::Ntlm),
            named.clone().with_package(AuthPackage::Negotiate),
            named.with_package(AuthPackage::Kerberos),
        ] {
            let dcom = || DcomClient::new(&server, credentials.clone());
            let http = WinRmConnector::http(&server, credentials.clone());
            let https = WinRmConnector::https(&server, credentials.clone(), Arc::clone(&tls));
            let package = credentials.package;
            for (name, connector, transport) in [
                ("HTTP", http.clone(), WmiTransport::WinRm),
                ("HTTPS", https, WmiTransport::WinRm),
                ("DCOM", http, WmiTransport::Dcom),
            ] {
                let result = query(connector, dcom(), transport).await;
                assert!(result.is_ok(), "{package:?} over {name}: {result:?}");
            }
        }
    }

    /// The lab's certificate is its own: this test is about the login, which is bound to that certificate.
    #[derive(Debug)]
    struct AnyCertificate;

    impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Runs the live test in a process of the user of this one, whose network credentials are the account.
    #[test]
    fn as_the_current_user() {
        let Some((server, account)) = lab() else { return };
        if account.is_current_user() {
            return;
        }
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (_, user) = account.username.split_once('\\').expect("DOMAIN\\user");
        let (_, domain) = server.split_once('.').expect("the full name of the server");
        let (user, domain, password) = (wide(user), wide(domain), wide(&account.password));
        let program = std::env::current_exe().unwrap();
        let mut command = wide(&format!("\"{}\" a_windows_server", program.display()));
        // As this one, without the account.
        let variables = std::env::vars_os()
            .filter(|(name, _)| name != "IRONWMI_TEST_USER")
            .filter(|(_, value)| !value.to_string_lossy().contains(&account.password))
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
        assert_eq!((waited, code), (WAIT_OBJECT_0, 0), "the test of the current user");
    }
}
