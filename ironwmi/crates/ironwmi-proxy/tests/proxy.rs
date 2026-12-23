//! A client through the proxy to ironwmi-server, and to a Windows server when the live variables are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ironwmi_proxy::{AllowAll, Decision, Policy, WinRmProxy};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::inspect::{Operation, RequestInfo, replace_text};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, Error, WinRmClient, WinRmConnector};

const NAMESPACE: &str = "root\\cimv2";

async fn server() -> WinRmServer {
    let mut repository = Repository::new();
    for (name, handle) in [("System", "4"), ("cmd.exe", "100")] {
        repository.add(
            NAMESPACE,
            Instance::new("Win32_Process", "")
                .with("Name", Value::Text(name.into()))
                .with("Handle", Value::Text(handle.into())),
        );
    }
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Terminate",
        Box::new(|_, _| Ok(vec![("ReturnValue".into(), Value::Text("0".into()))])),
    );
    // The server's account, which only the proxy knows.
    WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap()
}

async fn connect(proxy: &WinRmProxy, user: &str, password: &str) -> Result<WinRmClient, Error> {
    WinRmClient::connect_ntlm(
        &proxy.address().to_string(),
        Credentials::new(user.to_owned(), password.to_owned()),
        NAMESPACE,
    )
    .await
}

fn upstream(server: &WinRmServer) -> WinRmConnector {
    WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "server secret".to_owned()),
    )
}

/// The client learns neither the address of the server nor what it said of the proxy's credentials.
#[tokio::test(flavor = "multi_thread")]
async fn failures_do_not_tell_about_the_server() {
    let server = server().await;
    let refused = WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "wrong".to_owned()),
    );
    let proxy = WinRmProxy::start(ServerConfig::with_user("alice", "proxy secret"), refused, AllowAll)
        .await
        .unwrap();
    let mut client = connect(&proxy, "alice", "proxy secret").await.unwrap();
    match client.query("SELECT * FROM Win32_Process").await {
        Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))) => {
            assert_eq!(fault.reason, "the proxy cannot reach the server");
        }
        other => panic!("{other:?}"),
    }
}

/// Queries, gets and method calls go through with the proxy's credentials; the client's are the proxy's own.
#[tokio::test(flavor = "multi_thread")]
async fn relays_with_injected_credentials() {
    let server = server().await;
    let proxy = WinRmProxy::start(
        ServerConfig::with_user("alice", "proxy secret"),
        upstream(&server),
        AllowAll,
    )
    .await
    .unwrap();
    let mut client = connect(&proxy, "alice", "proxy secret")
        .await
        .expect("connect to the proxy");
    let processes = client.query("SELECT * FROM Win32_Process").await.expect("query");
    assert_eq!(processes.len(), 2);
    client.set_batch_size(1);
    assert_eq!(
        client
            .query("SELECT Name FROM Win32_Process")
            .await
            .expect("paged")
            .len(),
        2
    );
    let system = client.get("Win32_Process", &[("Handle", "4")]).await.expect("get");
    assert_eq!(system.text("Name"), Some("System"));
    let output = client
        .invoke("Win32_Process", &[("Handle", "100")], "Terminate", &[])
        .await
        .expect("invoke");
    assert_eq!(output.text("ReturnValue"), Some("0"));
    let fault = client.get("Win32_Process", &[("Handle", "999")]).await;
    assert!(
        matches!(fault, Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(_)))),
        "{fault:?}"
    );

    // The server's credentials do not open the proxy, nor the proxy's the server.
    assert!(connect(&proxy, "service", "server secret").await.is_err());
    let direct = WinRmClient::connect_ntlm(
        &server.address().to_string(),
        Credentials::new("alice".to_owned(), "proxy secret".to_owned()),
        NAMESPACE,
    )
    .await;
    assert!(direct.is_err());
}

/// Read-only access: writes and method calls are refused at the proxy and never reach the server.
#[tokio::test(flavor = "multi_thread")]
async fn denies() {
    let server = server().await;
    let forwarded = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&forwarded);
    let policy = move |user: &str, request: &RequestInfo, _: &str| {
        if request.operation.is_read_only() {
            counter.fetch_add(1, Ordering::Relaxed);
            Decision::Allow
        } else {
            Decision::Deny(format!("{user} may only read"))
        }
    };
    let proxy = WinRmProxy::start(
        ServerConfig::with_user("alice", "proxy secret"),
        upstream(&server),
        policy,
    )
    .await
    .unwrap();
    let mut client = connect(&proxy, "alice", "proxy secret").await.unwrap();
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    let denied = client
        .invoke("Win32_Process", &[("Handle", "100")], "Terminate", &[])
        .await;
    let Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))) = denied else {
        panic!("{denied:?}")
    };
    assert_eq!(fault.subcode.as_deref(), Some("w:AccessDenied"));
    assert_eq!(fault.reason, "alice may only read");
    assert!(client.delete("Win32_Process", &[("Handle", "4")]).await.is_err());
    // Both processes are still there.
    let mut direct = WinRmClient::connect_ntlm(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "server secret".to_owned()),
        NAMESPACE,
    )
    .await
    .unwrap();
    assert_eq!(direct.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    // The query (one Enumerate: the results fit in its response).
    assert_eq!(forwarded.load(Ordering::Relaxed), 1);
}

/// A policy that rewrites queries, sees responses, and per-user upstreams.
#[tokio::test(flavor = "multi_thread")]
async fn rewrites_and_routes() {
    struct OnlyCmd;
    impl Policy for OnlyCmd {
        fn request(&self, _user: &str, request: &RequestInfo, envelope: &str) -> Decision {
            match (&request.operation, request.query()) {
                (Operation::Enumerate, Some(_)) => Decision::Rewrite(
                    replace_text(
                        envelope,
                        &["Body", "Enumerate", "Filter"],
                        "SELECT * FROM Win32_Process WHERE Name = 'cmd.exe'",
                    )
                    .unwrap(),
                ),
                _ => Decision::Allow,
            }
        }

        fn response(&self, _user: &str, _request: &RequestInfo, response: &mut String) {
            *response = response.replace("cmd.exe", "redacted.exe");
        }
    }
    let server = server().await;
    let connector = upstream(&server);
    let routes = move |user: &str| (user == "alice").then(|| connector.clone());
    let mut config = ServerConfig::with_user("alice", "proxy secret");
    config.users.push(ironwmi_server::User {
        username: "bob".into(),
        password: "bob secret".into(),
    });
    let proxy = WinRmProxy::start(config.clone(), routes, OnlyCmd).await.unwrap();
    let mut alice = connect(&proxy, "alice", "proxy secret").await.unwrap();
    let processes = alice.query("SELECT * FROM Win32_Process").await.unwrap();
    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].text("Name"), Some("redacted.exe"));

    let mut bob = connect(&proxy, "bob", "bob secret").await.unwrap();
    let refused = bob.query("SELECT * FROM Win32_Process").await;
    assert!(
        matches!(&refused, Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(f))) if f.subcode.as_deref() == Some("w:AccessDenied")),
        "{refused:?}"
    );
}

/// Through the proxy to a Windows server, with the lab's credentials held by the proxy only.
#[tokio::test(flavor = "multi_thread")]
async fn relays_to_windows() {
    let (Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let mut credentials = Credentials::new(user, password);
    if let Ok(kdc) = std::env::var("IRONWMI_TEST_KDC") {
        credentials.kdc_url = Some(kdc);
    }
    let upstream = WinRmConnector::http(&server, credentials);
    let policy = |_: &str, request: &RequestInfo, _: &str| {
        if request.class.as_deref() == Some("Win32_Process") && !request.operation.is_read_only() {
            Decision::Deny("no process changes through this proxy".into())
        } else {
            Decision::Allow
        }
    };
    let proxy = WinRmProxy::start(ServerConfig::with_user("alice", "proxy secret"), upstream, policy)
        .await
        .unwrap();
    let mut client = connect(&proxy, "alice", "proxy secret")
        .await
        .expect("connect to the proxy");
    let os = client
        .query("SELECT Caption FROM Win32_OperatingSystem")
        .await
        .expect("query through the proxy");
    assert!(os[0].text("Caption").unwrap().contains("Windows"));
    let winrm = client.get("Win32_Service", &[("Name", "WinRM")]).await.expect("get");
    assert_eq!(winrm.text("State"), Some("Running"));
    let identity = client.identify().await.expect("identify through the proxy");
    assert!(identity.product_vendor.contains("Microsoft"), "{identity:?}");
    let denied = client
        .invoke(
            "Win32_Process",
            &[],
            "Create",
            &[("CommandLine", Value::Text("notepad.exe".into()))],
        )
        .await;
    assert!(denied.is_err());
    client.close().await.expect("close");
}

/// HTTPS on the client side: the client binds NTLM to the proxy's certificate; the proxy forwards over HTTP.
#[tokio::test(flavor = "multi_thread")]
async fn https_front() {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let ca = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("IronWMI proxy test CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let leaf = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .issuer_cert(&ca, &ca_key)
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();

    let server = server().await;
    let proxy = WinRmProxy::bind_tls(
        "127.0.0.1:0".parse().unwrap(),
        ServerConfig::with_user("alice", "proxy secret"),
        upstream(&server),
        AllowAll,
        vec![leaf.to_der().unwrap()],
        key.to_pkcs8().unwrap(),
    )
    .await
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.to_der().unwrap()))
        .unwrap();
    let tls = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut client = WinRmConnector::https(
        &format!("localhost:{}", proxy.address().port()),
        Credentials::new("alice".to_owned(), "proxy secret".to_owned()),
        tls,
    )
    .connect(NAMESPACE)
    .await
    .expect("connect to the HTTPS proxy");
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
}

/// The policies shared with the DCOM filter: reads only, and no access to the denied classes, whether a
/// request names them as its resource or in its WQL.
#[tokio::test(flavor = "multi_thread")]
async fn shared_policies() {
    use ironwmi_proxy::{DeniedClasses, ReadOnly};

    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "").with("Handle", Value::Text("4".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Service", "").with("Name", Value::Text("WinRM".into())),
    );
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let proxy = WinRmProxy::start(
        ServerConfig::with_user("alice", "proxy secret"),
        upstream(&server),
        (ReadOnly, DeniedClasses::new(["win32_process"])),
    )
    .await
    .unwrap();
    let mut client = connect(&proxy, "alice", "proxy secret").await.unwrap();
    assert_eq!(client.query("SELECT * FROM Win32_Service").await.unwrap().len(), 1);
    let reason = |result: Result<_, Error>| match result {
        Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))) => fault.reason,
        other => panic!("{:?}", other.map(|_| ())),
    };
    assert_eq!(
        reason(client.query("SELECT * FROM Win32_Process").await.map(|_| ())),
        "access to Win32_Process is denied"
    );
    assert_eq!(
        reason(client.get("Win32_Process", &[("Handle", "4")]).await.map(|_| ())),
        "access to Win32_Process is denied"
    );
    assert_eq!(
        reason(client.delete("Win32_Service", &[("Name", "WinRM")]).await),
        "alice may only read"
    );
}

/// Windows' own WinRM client (PowerShell's CIM cmdlets) through the proxy to a Windows server, with a class
/// policy: everyday requests go through (nothing refused because the proxy cannot read it), the denied class
/// does not. Windows only, and only when `IRONWMI_PROXY_WINDOWS_CLIENT` is set besides the server's variables.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn windows_client_through_a_class_policy() {
    let (Ok(_), Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_PROXY_WINDOWS_CLIENT"),
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let upstream = WinRmConnector::http(&server, Credentials::new(user, password));
    let proxy = WinRmProxy::start(
        ServerConfig::with_user("alice", "proxy secret"),
        upstream,
        ironwmi_proxy::DeniedClasses::new(["Win32_Share"]),
    )
    .await
    .unwrap();
    let script = r#"
$ErrorActionPreference = 'Stop'
$credential = New-Object PSCredential('TEST\alice', (ConvertTo-SecureString 'proxy secret' -AsPlainText -Force))
$session = New-CimSession -ComputerName localhost -Port $env:PROXY_PORT -Credential $credential -Authentication Negotiate
"OS=" + (Get-CimInstance -CimSession $session Win32_OperatingSystem).Caption
"SERVICE=" + (Get-CimInstance -CimSession $session Win32_Service -Filter "Name='WinRM'").State
"CLASS=" + (Get-CimClass -CimSession $session Win32_Process).CimClassName
"OWNER=" + (Get-CimInstance -CimSession $session Win32_Process -Filter 'ProcessId=4' | Invoke-CimMethod -MethodName GetOwner).ReturnValue
"QUERY=" + @(Get-CimInstance -CimSession $session -Query 'SELECT Name FROM Win32_Service WHERE StartMode = "Auto"').Count
try { Get-CimInstance -CimSession $session Win32_Share | Out-Null; 'SHARE=allowed' } catch { 'SHARE=denied' }
"#;
    let port = proxy.address().port().to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("PROXY_PORT", port)
            .output()
    })
    .await
    .unwrap()
    .expect("powershell.exe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let line = |key: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(key).map(str::trim).map(str::to_owned))
            .unwrap_or_else(|| panic!("no {key} in:\n{stdout}\n{stderr}"))
    };
    assert!(line("OS=").contains("Windows"));
    assert_eq!(line("SERVICE="), "Running");
    assert_eq!(line("CLASS="), "Win32_Process");
    assert!(!line("OWNER=").is_empty());
    assert!(line("QUERY=").parse::<u32>().unwrap() > 0);
    assert_eq!(line("SHARE="), "denied");
}
