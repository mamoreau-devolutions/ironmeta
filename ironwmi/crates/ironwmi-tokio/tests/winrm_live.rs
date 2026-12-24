//! Live WinRM tests: run only with the `winrm` feature and when `IRONWMI_WINRM_SERVER` (`server` or
//! `server:port`), `IRONWMI_TEST_USER` (`DOMAIN\user`, an administrator) and `IRONWMI_TEST_PASSWORD` are set.
#![cfg(feature = "winrm")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_tokio::wmio::{CimBaseType, CimValue};
use ironwmi_tokio::wsman::{AssociationFilter, Value};
use ironwmi_tokio::{AuthPackage, CimStatus, Credentials, WinRmClient};

async fn connect() -> Option<WinRmClient> {
    let server = std::env::var("IRONWMI_WINRM_SERVER").ok()?;
    let user = std::env::var("IRONWMI_TEST_USER").ok()?;
    let password = std::env::var("IRONWMI_TEST_PASSWORD").ok()?;
    Some(
        WinRmClient::connect(&server, Credentials::new(user, password), "root\\cimv2")
            .await
            .expect("connect"),
    )
}

/// A process is started once, although the connection is lost before the answer: Windows has the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_is_asked_for_again() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Ok(server) = std::env::var("IRONWMI_WINRM_SERVER") else {
        return;
    };
    let Ok(user) = std::env::var("IRONWMI_TEST_USER") else {
        return;
    };
    let Ok(password) = std::env::var("IRONWMI_TEST_PASSWORD") else {
        return;
    };
    let host = server.split(':').next().unwrap().to_owned();
    let address = if server.contains(':') {
        server
    } else {
        format!("{server}:5985")
    };
    let (loses, connections) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let (is_lost, count) = (Arc::clone(&loses), Arc::clone(&connections));
    let dial = move || {
        let (address, is_lost, count) = (address.clone(), Arc::clone(&is_lost), Arc::clone(&count));
        async move {
            let mut server = tokio::net::TcpStream::connect(address).await?;
            count.fetch_add(1, Ordering::SeqCst);
            let (near, mut far) = tokio::io::duplex(1 << 16);
            tokio::spawn(async move {
                let (mut up, mut down) = (vec![0; 1 << 16], vec![0; 1 << 16]);
                loop {
                    tokio::select! {
                        count = far.read(&mut up) => match count {
                            Ok(count @ 1..) if server.write_all(&up[..count]).await.is_ok() => {}
                            _ => return,
                        },
                        count = server.read(&mut down) => match count {
                            Ok(_) if is_lost.swap(false, Ordering::SeqCst) => return,
                            Ok(count @ 1..) if far.write_all(&down[..count]).await.is_ok() => {}
                            _ => return,
                        },
                    }
                }
            });
            Ok(ironwmi_tokio::UpstreamStream::plain(near))
        }
    };
    let mut client = ironwmi_tokio::WinRmConnector::http(&host, Credentials::new(user, password))
        .with_robust_connections()
        .with_dialer(dial)
        .connect("root\\cimv2")
        .await
        .expect("connect");
    let mark = format!("ironwmi-{}", std::process::id());
    let query = format!("SELECT ProcessId FROM Win32_Process WHERE Name = 'cmd.exe' AND CommandLine LIKE '%{mark}%'");
    assert!(client.query(&query).await.expect("query").is_empty());
    loses.store(true, Ordering::SeqCst);
    let command = format!("cmd.exe /c ping -n 10 127.0.0.1 >nul & rem {mark}");
    let output = client
        .invoke("Win32_Process", &[], "Create", &[("CommandLine", Value::Text(command))])
        .await
        .expect("the answer that was kept");
    assert_eq!(output.text("ReturnValue"), Some("0"));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    let processes = client.query(&query).await.expect("query");
    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].text("ProcessId"), output.text("ProcessId"));
}

/// The codes that Windows' own client gives.
#[tokio::test(flavor = "multi_thread")]
async fn error_codes() {
    let Some(mut client) = connect().await else { return };
    for (query, status) in [
        ("SELECT * FROM Win32_Nope", CimStatus::INVALID_CLASS),
        ("SELECT Nope FROM Win32_Service", CimStatus::INVALID_PARAMETER),
        ("SELEKT", CimStatus::FAILED),
    ] {
        let error = client.query(query).await.expect_err(query);
        assert_eq!(error.hresult(), 0x8033_801A, "{error}");
        assert_eq!(error.cim_status(), status, "{error}");
        assert_eq!(error.message_id(), "HRESULT 0x8033801a", "{error}");
    }
    let error = client
        .get("Win32_Service", &[("Name", "ironwmi-nope")])
        .await
        .expect_err("no instance");
    assert_eq!(error.cim_status(), CimStatus::NOT_FOUND, "{error}");
}

/// The same `Win32_OperatingSystem` query as over DCOM, then a `Get` and a method call.
#[tokio::test(flavor = "multi_thread")]
async fn operating_system_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(os.len(), 1);
    let os = &os[0];
    assert_eq!(os.class_name.as_deref(), Some("Win32_OperatingSystem"));
    assert!(os.text("Caption").expect("Caption").contains("Windows"));
    assert!(matches!(
        os.get("LastBootUpTime").and_then(Value::to_cim_untyped),
        Some(CimValue::DateTime(_))
    ));
    assert!(os.get("LastBootUpTime").and_then(Value::as_date_time).is_some());
    assert!(
        os.get("NumberOfProcesses")
            .and_then(|v| v.to_cim(CimBaseType::Uint32.into()))
            .is_some()
    );

    client.set_batch_size(20);
    let services = client
        .query("SELECT Name, State FROM Win32_Service")
        .await
        .expect("multi-page query");
    assert!(services.len() > 10);
    assert!(services.iter().any(|s| s.text("Name") == Some("WinRM")));

    let winmgmt = client.get("Win32_Service", &[("Name", "Winmgmt")]).await.expect("Get");
    assert_eq!(winmgmt.text("State"), Some("Running"));

    let output = client
        .invoke("Win32_Service", &[("Name", "Winmgmt")], "InterrogateService", &[])
        .await
        .expect("Invoke");
    assert!(output.text("ReturnValue").is_some());

    let fault = client.get("Win32_Service", &[("Name", "NoSuchService")]).await;
    assert!(
        matches!(
            fault,
            Err(ironwmi_tokio::Error::WsMan(ironwmi_tokio::wsman::Error::Fault(_)))
        ),
        "{fault:?}"
    );
    client.close().await.expect("close");
}

/// Kerberos, and SPNEGO with Kerberos, when `IRONWMI_TEST_KDC` (`tcp://kdc.example.com:88`) is set;
/// `IRONWMI_WINRM_SERVER` must then be the server's FQDN (SPN `HTTP/fqdn`).
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_over_winrm() {
    let (Ok(server), Ok(user), Ok(password), Ok(kdc)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
        std::env::var("IRONWMI_TEST_KDC"),
    ) else {
        return;
    };
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let mut credentials = Credentials::new(user.clone(), password.clone()).with_package(package);
        credentials.kdc_url = Some(kdc.clone());
        let mut client = WinRmClient::connect(&server, credentials, "root\\cimv2")
            .await
            .unwrap_or_else(|e| panic!("connect with {package:?}: {e}"));
        let os = client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .unwrap_or_else(|e| panic!("query with {package:?}: {e}"));
        assert!(os[0].text("Caption").expect("Caption").contains("Windows"));
        client.close().await.expect("close");
    }
}

/// WS-Transfer `Create`, `Get`, `Put` and `Delete` of a `Win32_Environment` variable.
#[tokio::test(flavor = "multi_thread")]
async fn environment_create_put_delete_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let name = format!("IronWmiWinRm{}", std::process::id());
    let selectors = [("Name", name.as_str()), ("UserName", "<SYSTEM>")];
    let reference = client
        .create(
            "Win32_Environment",
            &[
                ("Name", Value::Text(name.clone())),
                ("UserName", Value::Text("<SYSTEM>".into())),
                ("VariableValue", Value::Text("one".into())),
            ],
        )
        .await
        .expect("Create");
    assert_eq!(reference.class_name(), "Win32_Environment");

    let variable = client.get("Win32_Environment", &selectors).await.expect("Get");
    assert_eq!(variable.text("VariableValue"), Some("one"));

    let updated = client
        .put(
            "Win32_Environment",
            &selectors,
            &[
                ("Name", Value::Text(name.clone())),
                ("UserName", Value::Text("<SYSTEM>".into())),
                ("VariableValue", Value::Text("two".into())),
            ],
        )
        .await;
    client.delete("Win32_Environment", &selectors).await.expect("Delete");
    assert_eq!(updated.expect("Put").text("VariableValue"), Some("two"));
    assert!(client.get("Win32_Environment", &selectors).await.is_err());
    client.close().await.expect("close");
}

/// HTTPS on port 5986 when `IRONWMI_WINRM_HTTPS_SERVER` is set. The lab's listener has a self-signed
/// certificate, so this test checks the handshake signatures but not the certificate chain.
#[cfg(feature = "winrm-tls")]
#[tokio::test(flavor = "multi_thread")]
async fn operating_system_over_https() {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AnyCertificate(Arc<CryptoProvider>);

    impl ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let (Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_WINRM_HTTPS_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("protocols")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let mut client =
        WinRmClient::connect_https(&server, Credentials::new(user, password), "root\\cimv2", Arc::new(tls))
            .await
            .expect("connect over HTTPS");
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert!(os[0].text("Caption").expect("Caption").contains("Windows"));
    client.close().await.expect("close");
}

/// Class definitions over WinRM: keys and method signatures, typed query results and typed method calls.
#[tokio::test(flavor = "multi_thread")]
async fn typed_values_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let process = client.class_schema("Win32_Process").await.expect("class schema");
    assert_eq!(process.superclass.as_deref(), Some("CIM_Process"));
    assert_eq!(process.keys().collect::<Vec<_>>(), ["Handle"]);
    let create = process.method("Create").expect("Create");
    assert!(create.is_static);
    assert!(create.parameters.iter().any(|p| p.name == "CommandLine" && p.input));
    assert!(create.parameters.iter().any(|p| p.name == "ProcessId" && p.output));

    let os = client
        .query_typed("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("typed query");
    assert!(matches!(os[0].get("NumberOfProcesses"), Some(CimValue::Uint32(n)) if *n > 0));
    assert!(matches!(os[0].get("LastBootUpTime"), Some(CimValue::DateTime(_))));
    // One element, but an array by its class.
    assert!(matches!(os[0].get("MUILanguages"), Some(CimValue::Array(_))));

    let fragment = client
        .query_typed("SELECT Name, ProcessId FROM Win32_Process WHERE ProcessId = 4")
        .await
        .expect("typed fragment query");
    assert_eq!(fragment[0].get("ProcessId"), Some(&CimValue::Uint32(4)));

    let output = client
        .invoke_typed(
            "Win32_Process",
            &[],
            "Create",
            &[(
                "CommandLine",
                CimValue::String("cmd.exe /c ping -n 60 127.0.0.1 > nul".into()),
            )],
        )
        .await
        .expect("typed Create");
    assert_eq!(output[0], ("ReturnValue".to_owned(), Some(CimValue::Uint32(0))));
    let pid = output
        .iter()
        .find(|(n, _)| n == "ProcessId")
        .and_then(|(_, v)| v.as_ref())
        .and_then(CimValue::as_u64)
        .expect("ProcessId");
    let output = client
        .invoke_typed(
            "Win32_Process",
            &[("Handle", &pid.to_string())],
            "Terminate",
            &[("Reason", CimValue::Uint32(0))],
        )
        .await
        .expect("typed Terminate");
    assert_eq!(output[0].1, Some(CimValue::Uint32(0)));
    client.close().await.expect("close");
}

/// An embedded instance as input parameter: `Win32_Process.Create` with a `Win32_ProcessStartup` that asks
/// for the below-normal priority class, seen on the new process.
#[tokio::test(flavor = "multi_thread")]
async fn embedded_instance_parameter_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let startup = ironwmi_tokio::wsman::Instance::new(
        "Win32_ProcessStartup",
        ironwmi_tokio::wsman::wmi_resource_uri("root\\cimv2", "Win32_ProcessStartup"),
    )
    .with("PriorityClass", Value::Text("16384".into()));
    let output = client
        .invoke(
            "Win32_Process",
            &[],
            "Create",
            &[
                (
                    "CommandLine",
                    Value::Text("cmd.exe /c ping -n 60 127.0.0.1 > nul".into()),
                ),
                ("ProcessStartupInformation", Value::Instance(startup)),
            ],
        )
        .await
        .expect("Create");
    assert_eq!(output.text("ReturnValue"), Some("0"));
    let pid = output.text("ProcessId").expect("ProcessId").to_owned();
    let process = client
        .query_typed(&format!("SELECT Priority FROM Win32_Process WHERE ProcessId = {pid}"))
        .await
        .expect("query");
    let _ = client
        .invoke("Win32_Process", &[("Handle", &pid)], "Terminate", &[])
        .await;
    // Below normal: base priority 6 (normal is 8).
    assert_eq!(process[0].get("Priority"), Some(&CimValue::Uint32(6)));
    client.close().await.expect("close");
}

/// CredSSP (TLS tunneled in the HTTP headers, credential delegation, TLS-sealed messages) when
/// `IRONWMI_WINRM_CREDSSP` is set: the server must allow CredSSP (`WSMan:\localhost\Service\Auth\CredSSP`).
#[cfg(feature = "winrm-credssp")]
#[tokio::test(flavor = "multi_thread")]
async fn credssp_over_winrm() {
    let (Ok(server), Ok(user), Ok(password), Ok(false)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
        std::env::var("IRONWMI_WINRM_CREDSSP").map(|v| v.is_empty()),
    ) else {
        return;
    };
    // Without a KDC, or with an address as the server, this is NTLM.
    let mut client = ironwmi_tokio::WinRmConnector::credssp(&server, Credentials::new(user, password))
        .allow_ntlm_delegation()
        .connect("root\\cimv2")
        .await
        .expect("connect with CredSSP");
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert!(os[0].text("Caption").expect("Caption").contains("Windows"));
    // A response larger than one 16 KiB TLS part.
    client.set_batch_size(500);
    let services = client.query("SELECT * FROM Win32_Service").await.expect("large query");
    assert!(services.len() > 50);
    client.close().await.expect("close");
}

/// WS-Eventing: the creation event of a process started over the same connection, with its embedded
/// `TargetInstance`, then `Unsubscribe`.
#[tokio::test(flavor = "multi_thread")]
async fn process_creation_event_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let mut subscription = client
        .subscribe(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 \
             WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'",
        )
        .await
        .expect("Subscribe");
    // No event yet: the pull times out empty.
    let none = client
        .next_events(&mut subscription, 10, 500)
        .await
        .expect("empty pull");
    let output = client
        .invoke(
            "Win32_Process",
            &[],
            "Create",
            &[(
                "CommandLine",
                Value::Text("cmd.exe /c ping -n 30 127.0.0.1 > nul".into()),
            )],
        )
        .await
        .expect("Create");
    let pid = output.text("ProcessId").expect("ProcessId").to_owned();
    let mut seen = false;
    for _ in 0..10 {
        for event in client
            .next_events(&mut subscription, 10, 2000)
            .await
            .expect("pull events")
        {
            assert_eq!(event.class_name.as_deref(), Some("__InstanceCreationEvent"));
            let Some(Value::Instance(target)) = event.get("TargetInstance") else {
                panic!("no TargetInstance: {event:?}")
            };
            if target.text("ProcessId") == Some(pid.as_str()) {
                seen = true;
            }
        }
        if seen {
            break;
        }
    }
    let mut stale = subscription.clone();
    client.unsubscribe(subscription).await.expect("Unsubscribe");
    assert!(
        client.next_events(&mut stale, 1, 500).await.is_err(),
        "pull after Unsubscribe"
    );
    let _ = client
        .invoke("Win32_Process", &[("Handle", &pid)], "Terminate", &[])
        .await;
    assert!(none.iter().all(|e| e.get("TargetInstance").is_some()));
    assert!(seen, "no creation event for process {pid}");
    client.close().await.expect("close");
}

/// Association queries: what Winmgmt depends on (RpcSs), and the `Win32_DependentService` associations that
/// refer to it.
#[tokio::test(flavor = "multi_thread")]
async fn associations_over_winrm() {
    use ironwmi_tokio::wsman::AssociationFilter;
    let Some(mut client) = connect().await else { return };
    let antecedents = client
        .associators(
            "Win32_Service",
            &[("Name", "Winmgmt")],
            &AssociationFilter {
                association_class: Some("Win32_DependentService".into()),
                role: Some("Dependent".into()),
                ..AssociationFilter::default()
            },
        )
        .await
        .expect("associators");
    assert!(
        antecedents.iter().any(|s| s.text("Name") == Some("RpcSs")),
        "{antecedents:?}"
    );
    assert!(
        antecedents
            .iter()
            .all(|s| s.class_name.as_deref() == Some("Win32_Service"))
    );

    let all = client
        .associators("Win32_Service", &[("Name", "Winmgmt")], &AssociationFilter::default())
        .await
        .expect("unfiltered associators");
    assert!(all.len() >= antecedents.len());

    let references = client
        .references(
            "Win32_Service",
            &[("Name", "Winmgmt")],
            &AssociationFilter {
                result_class: Some("Win32_DependentService".into()),
                ..AssociationFilter::default()
            },
        )
        .await
        .expect("references");
    assert!(!references.is_empty());
    for association in &references {
        assert_eq!(association.class_name.as_deref(), Some("Win32_DependentService"));
        let names: Vec<String> = ["Antecedent", "Dependent"]
            .iter()
            .filter_map(|role| match association.get(role) {
                Some(Value::Reference(reference)) => Some(reference.to_path()),
                _ => None,
            })
            .collect();
        assert_eq!(names.len(), 2, "{association:?}");
        assert!(names.iter().any(|path| path.contains("\"Winmgmt\"")), "{names:?}");
    }
    client.close().await.expect("close");
}

/// `Identify`: without credentials (only the stack version), then on the authenticated connection (the OS
/// version and the security profiles).
#[tokio::test(flavor = "multi_thread")]
async fn identify_over_winrm() {
    let Ok(server) = std::env::var("IRONWMI_WINRM_SERVER") else {
        return;
    };
    let Some(mut client) = connect().await else { return };
    let anonymous = ironwmi_tokio::identify(&server)
        .await
        .expect("unauthenticated Identify");
    assert_eq!(anonymous.product_vendor, "Microsoft Corporation");
    assert!(anonymous.product_version.starts_with("OS: 0.0.0"), "{anonymous:?}");
    assert!(anonymous.security_profiles.is_empty());
    let identity = client.identify().await.expect("Identify");
    assert!(!identity.product_version.starts_with("OS: 0.0.0"), "{identity:?}");
    assert!(
        identity
            .security_profiles
            .iter()
            .any(|p| p.ends_with("/http/spnego-kerberos")),
        "{identity:?}"
    );
    client.close().await.expect("close");
}

/// `EnumerateObjectAndEPR`: object paths from the server, reference-valued keys included.
#[tokio::test(flavor = "multi_thread")]
async fn queries_with_references_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let path =
        |instances: &[ironwmi_tokio::wsman::Instance]| instances[0].reference.as_ref().expect("a reference").to_path();
    let winrm = client
        .query_with_references("SELECT Name, State FROM Win32_Service WHERE Name = 'WinRM'")
        .await
        .expect("query");
    assert_eq!(path(&winrm), r#"Win32_Service.Name="WinRM""#);
    let os = client
        .query_with_references("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("singleton");
    assert_eq!(path(&os), "Win32_OperatingSystem=@");
    let dependencies = client
        .query_with_references(
            r#"REFERENCES OF {Win32_Service.Name="Winmgmt"} WHERE ResultClass = Win32_DependentService"#,
        )
        .await
        .expect("associations");
    assert!(
        dependencies.iter().any(|d| path(core::slice::from_ref(d))
            == r#"Win32_DependentService.Antecedent="Win32_Service.Name=\"RpcSs\"",Dependent="Win32_Service.Name=\"Winmgmt\"""#),
        "{dependencies:?}"
    );
    client.close().await.expect("close");
}

/// Enumerate options (`EnumerateEPR`, no optimization) and lifetimes as WinRM implements them: `e:Expires`
/// granted on `Subscribe`, `Renew` and `n:Expires` on `Enumerate` refused.
#[tokio::test(flavor = "multi_thread")]
async fn enumerate_options_and_renew_over_winrm() {
    use ironwmi_tokio::wsman::request::{EnumerateOptions, EnumerationMode};
    let Some(mut client) = connect().await else { return };
    let services = client
        .enumerate(
            "Win32_Service",
            &EnumerateOptions {
                max_elements: 50,
                optimize: false,
                mode: EnumerationMode::References,
                ..EnumerateOptions::default()
            },
        )
        .await
        .expect("EnumerateEPR");
    assert!(services.len() > 50, "{}", services.len());
    assert!(
        services
            .iter()
            .any(|s| s.reference.as_ref().map(|r| r.to_path()).as_deref() == Some(r#"Win32_Service.Name="WinRM""#)),
        "{:?}",
        services.first()
    );
    let winrm = client
        .enumerate(
            "",
            &EnumerateOptions {
                mode: EnumerationMode::ObjectsAndReferences,
                wql: Some("SELECT Name FROM Win32_Service WHERE Name = 'WinRM'".into()),
                ..EnumerateOptions::default()
            },
        )
        .await
        .expect("EnumerateObjectAndEPR with WQL");
    assert_eq!(winrm.len(), 1);

    let mut subscription = client
        .subscribe_expiring(
            "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'",
            Some(120_000),
        )
        .await
        .expect("Subscribe");
    assert_eq!(subscription.expires_ms(), Some(120_000));
    let renewed = client.renew(&mut subscription, 300_000).await;
    client.unsubscribe(subscription).await.expect("Unsubscribe");
    let refused = renewed.expect_err("WinRM does not renew");
    assert!(refused.to_string().contains("UnableToRenew"), "{refused}");
    let refused = client
        .enumerate(
            "Win32_Service",
            &EnumerateOptions {
                expires_ms: Some(60_000),
                ..EnumerateOptions::default()
            },
        )
        .await
        .expect_err("WinRM has no enumeration expiry");
    assert!(refused.to_string().contains("UnsupportedFeature"), "{refused}");
    client.close().await.expect("close");
}

/// A small envelope size makes smaller pages, not fewer results; WinRM refuses sizes below 8192.
#[tokio::test(flavor = "multi_thread")]
async fn envelope_size_and_operation_timeout() {
    let Some(mut client) = connect().await else { return };
    let all = client
        .query("SELECT Name FROM Win32_Process")
        .await
        .expect("query")
        .len();
    client.set_max_envelope_size(8192);
    client.set_operation_timeout(std::time::Duration::from_secs(20));
    let small = client
        .query("SELECT Name FROM Win32_Process")
        .await
        .expect("small envelopes")
        .len();
    // Processes come and go between the two queries.
    assert!(small.abs_diff(all) < 10, "{small} vs {all}");
    client.set_max_envelope_size(2000);
    let refused = client.query("SELECT Name FROM Win32_Process").await;
    assert!(
        matches!(&refused, Err(ironwmi_tokio::Error::WsMan(ironwmi_tokio::wsman::Error::Fault(f))) if f.subcode.as_deref() == Some("w:EncodingLimit")),
        "{refused:?}"
    );
    client.close().await.expect("close");
}

/// Kerberos through a KDC proxy ([MS-KKDCP]): an in-test proxy relays to `IRONWMI_TEST_KDC`, over HTTP and,
/// with a test CA, over HTTPS; CredSSP too when `IRONWMI_WINRM_CREDSSP` is set.
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_through_a_kdc_proxy() {
    let (Ok(server), Ok(user), Ok(password), Ok(kdc)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
        std::env::var("IRONWMI_TEST_KDC"),
    ) else {
        return;
    };
    let kdc = kdc.trim_start_matches("tcp://").to_owned();
    let proxy = ironwmi_server::KdcProxyServer::start(kdc.clone())
        .await
        .expect("KDC proxy");
    let credentials = |package, url: String| {
        let mut credentials = Credentials::new(user.clone(), password.clone()).with_package(package);
        credentials.kdc_url = Some(url);
        credentials
    };
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let before = proxy.requests();
        let mut client = WinRmClient::connect(&server, credentials(package, proxy.url(false)), "root\\cimv2")
            .await
            .unwrap_or_else(|e| panic!("connect with {package:?} through the KDC proxy: {e}"));
        let os = client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query");
        assert!(os[0].text("Caption").expect("Caption").contains("Windows"));
        client.close().await.expect("close");
        // AS-REQ (twice, with pre-authentication) and TGS-REQ.
        assert!(
            proxy.requests() >= before + 2,
            "{package:?}: {} relayed",
            proxy.requests() - before
        );
    }

    #[cfg(feature = "winrm-tls")]
    {
        let (ca, chain, key) = proxy_certificates();
        let https = ironwmi_server::KdcProxyServer::start_tls(kdc.clone(), chain, key)
            .await
            .expect("HTTPS proxy");
        let url = format!("https://localhost:{}/KdcProxy", https.address().port());
        let trusting = ironwmi_tokio::KdcProxyConfig {
            ca_certificate: Some(ca),
            ..ironwmi_tokio::KdcProxyConfig::default()
        };
        let mut client = ironwmi_tokio::WinRmConnector::http(&server, credentials(AuthPackage::Kerberos, url.clone()))
            .with_kdc_proxy(trusting.clone())
            .connect("root\\cimv2")
            .await
            .expect("connect through the HTTPS KDC proxy");
        client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query");
        client.close().await.expect("close");
        assert!(https.requests() >= 2);

        // Without the CA, the proxy is not trusted and nothing reaches the KDC.
        let relayed = https.requests();
        let refused =
            WinRmClient::connect(&server, credentials(AuthPackage::Kerberos, url.clone()), "root\\cimv2").await;
        assert!(refused.is_err());
        assert_eq!(https.requests(), relayed);

        #[cfg(feature = "winrm-credssp")]
        if std::env::var("IRONWMI_WINRM_CREDSSP").is_ok_and(|v| !v.is_empty()) {
            let mut client = ironwmi_tokio::WinRmConnector::credssp(&server, credentials(AuthPackage::Negotiate, url))
                .with_kdc_proxy(trusting)
                .connect("root\\cimv2")
                .await
                .expect("CredSSP through the HTTPS KDC proxy");
            client
                .query("SELECT Caption FROM Win32_OperatingSystem")
                .await
                .expect("query");
            client.close().await.expect("close");
            assert!(https.requests() > relayed);
        }
    }
}

/// A test CA (DER), and a `localhost` chain with its PKCS #8 key, for the HTTPS KDC proxy.
#[cfg(feature = "winrm-tls")]
fn proxy_certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};

    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let validity = || (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("IronWMI KDC proxy CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .issuer_cert(&ca, &ca_key)
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let ca = ca.to_der().unwrap();
    (ca.clone(), vec![leaf.to_der().unwrap(), ca], key.to_pkcs8().unwrap())
}

/// Kerberos through a real KDC proxy (such as Windows' KPSSVC) when `IRONWMI_TEST_KDC_PROXY`
/// (`https://server/KdcProxy`) and `IRONWMI_TEST_KDC_PROXY_CA` (the file of the CA that issued its
/// certificate, DER or PEM) are set: WinRM, CredSSP when `IRONWMI_WINRM_CREDSSP` is set, and DCOM.
#[cfg(feature = "winrm-tls")]
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_through_a_real_kdc_proxy() {
    let (Ok(server), Ok(user), Ok(password), Ok(proxy), Ok(ca)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
        std::env::var("IRONWMI_TEST_KDC_PROXY"),
        std::env::var("IRONWMI_TEST_KDC_PROXY_CA"),
    ) else {
        return;
    };
    let config = ironwmi_tokio::KdcProxyConfig {
        ca_certificate: Some(std::fs::read(ca).expect("CA certificate")),
        ..ironwmi_tokio::KdcProxyConfig::default()
    };
    let credentials = |package| {
        Credentials::new(user.clone(), password.clone())
            .with_package(package)
            .with_kdc_url(proxy.clone())
    };
    let mut client = ironwmi_tokio::WinRmConnector::http(&server, credentials(AuthPackage::Kerberos))
        .with_kdc_proxy(config.clone())
        .connect("root\\cimv2")
        .await
        .expect("WinRM through the KDC proxy");
    client
        .query("SELECT Caption FROM Win32_OperatingSystem")
        .await
        .expect("query");
    client.close().await.expect("close");

    #[cfg(feature = "winrm-credssp")]
    if std::env::var("IRONWMI_WINRM_CREDSSP").is_ok_and(|v| !v.is_empty()) {
        let mut client = ironwmi_tokio::WinRmConnector::credssp(&server, credentials(AuthPackage::Negotiate))
            .with_kdc_proxy(config.clone())
            .connect("root\\cimv2")
            .await
            .expect("CredSSP through the KDC proxy");
        client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query");
        client.close().await.expect("close");
    }

    let dcom = ironwmi_tokio::WmiClient::connect_with_kdc_proxy(
        &server,
        credentials(AuthPackage::Kerberos),
        "root\\cimv2",
        config,
    )
    .await
    .expect("DCOM through the KDC proxy");
    assert_eq!(
        dcom.query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query")
            .len(),
        1
    );
}

/// TLS run outside the client, as Devolutions Gateway runs it on `/jet/fwd/tls`, to `IRONWMI_WINRM_HTTPS_SERVER`:
/// NTLM bound with the certificate's SHA-256 thumbprint as the `tls-server-end-point` hash (the server
/// certificate must be signed with SHA-256). With `IRONWMI_WINRM_CBT_STRICT` set (the server's
/// `CbtHardeningLevel` is Strict), a client without a binding, or with a wrong one, must be refused.
#[cfg(feature = "winrm-tls")]
#[tokio::test(flavor = "multi_thread")]
async fn end_point_hash_over_https() {
    use std::sync::Arc;

    use ironwmi_server::compat::TokioIo;
    use ironwmi_winrm::{NoKdc, Target};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let (Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_WINRM_HTTPS_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let strict = std::env::var_os("IRONWMI_WINRM_CBT_STRICT").is_some();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("protocols")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth(),
    ));
    let base = Target::https(&server);

    /// Connects over TLS that the test runs; `hash`: `None` for no binding, empty for the certificate's
    /// SHA-256 thumbprint (as a gateway token pins it), or this hash.
    async fn connect(
        connector: &tokio_rustls::TlsConnector,
        base: &Target,
        credentials: &Credentials,
        hash: Option<Vec<u8>>,
        kdc: &mut impl ironwmi_winrm::KdcSender,
    ) -> ironwmi_winrm::Result<
        ironwmi_winrm::WinRmClient<TokioIo<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>>,
    > {
        let tcp = tokio::net::TcpStream::connect((base.server.as_str(), base.port))
            .await
            .expect("TCP");
        let name = ServerName::try_from(base.server.clone()).expect("server name");
        let tls = connector.connect(name, tcp).await.expect("TLS");
        let certificate = tls.get_ref().1.peer_certificates().expect("certificate")[0].to_vec();
        let thumbprint = picky::hash::HashAlgorithm::SHA2_256.digest(&certificate);
        let mut target = base.clone();
        target.end_point_hash = hash.map(|hash| if hash.is_empty() { thumbprint } else { hash });
        ironwmi_winrm::WinRmClient::connect(TokioIo(tls), &target, credentials, "root\\cimv2", kdc).await
    }

    // NTLM, then Kerberos through a KDC proxy when `IRONWMI_TEST_KDC_PROXY` and `IRONWMI_TEST_KDC_PROXY_CA`
    // give one.
    let ntlm = Credentials::new(user.clone(), password.clone()).with_package(AuthPackage::Ntlm);
    let mut packages = vec![(ntlm, None)];
    if let (Ok(proxy), Ok(ca)) = (
        std::env::var("IRONWMI_TEST_KDC_PROXY"),
        std::env::var("IRONWMI_TEST_KDC_PROXY_CA"),
    ) {
        let network = ironwmi_tokio::KdcProxyConfig {
            ca_certificate: Some(std::fs::read(ca).expect("CA certificate")),
            ..ironwmi_tokio::KdcProxyConfig::default()
        }
        .network_client();
        let kerberos = Credentials::new(user, password)
            .with_package(AuthPackage::Kerberos)
            .with_kdc_url(proxy);
        packages.push((kerberos, Some(network)));
    }
    for (credentials, network) in &packages {
        let package = credentials.package;
        let attempt = async |hash: Option<Vec<u8>>| match network {
            Some(network) => {
                let mut kdc = ironwmi_winrm::Blocking(network.as_ref());
                Box::pin(connect(&connector, &base, credentials, hash, &mut kdc)).await
            }
            None => Box::pin(connect(&connector, &base, credentials, hash, &mut NoKdc)).await,
        };
        let unbound = attempt(None).await;
        let wrong = attempt(Some(vec![0x55; 32])).await;
        if strict {
            assert!(
                unbound.is_err(),
                "a Strict server refuses {package:?} without a binding"
            );
            assert!(
                wrong.is_err(),
                "a Strict server refuses {package:?} with a wrong binding"
            );
        }
        let mut client = attempt(Some(Vec::new()))
            .await
            .unwrap_or_else(|e| panic!("{package:?} bound with the thumbprint: {e}"));
        let os = client
            .query("SELECT * FROM Win32_OperatingSystem")
            .await
            .expect("query");
        assert!(os[0].text("Caption").expect("Caption").contains("Windows"));
        client.close().await.expect("close");
    }
}

/// The WMI context as `wmi:` options, as over DCOM: with `__ProviderArchitecture` 32 (and
/// `__RequiredArchitecture`), a key the registry provider creates under `SOFTWARE` lands in the 32-bit view
/// (`SOFTWARE\WOW6432Node`) of a 64-bit server.
#[tokio::test(flavor = "multi_thread")]
async fn options_select_provider_architecture_over_winrm() {
    use ironwmi_tokio::wsman::WsOption;

    const HKEY_LOCAL_MACHINE: u32 = 0x8000_0002;
    let Some(mut client) = connect().await else { return };
    let name = format!("IronWmiWinRm{}", std::process::id());
    let wow32 = vec![
        WsOption::wmi_int("__ProviderArchitecture", 32),
        WsOption::wmi_bool("__RequiredArchitecture", true),
    ];
    let registry = async |client: &mut WinRmClient, method: &str, key: &str| {
        let output = client
            .invoke_typed(
                "StdRegProv",
                &[],
                method,
                &[
                    ("hDefKey", CimValue::Uint32(HKEY_LOCAL_MACHINE)),
                    ("sSubKeyName", CimValue::String(key.into())),
                ],
            )
            .await
            .expect("StdRegProv");
        output.into_iter().collect::<std::collections::HashMap<_, _>>()
    };
    let return_value = |output: &std::collections::HashMap<String, Option<CimValue>>| {
        output.get("ReturnValue").cloned().flatten().and_then(|v| v.as_u64())
    };

    client.set_options(wow32.clone());
    let created = registry(&mut client, "CreateKey", &format!("SOFTWARE\\{name}")).await;
    assert_eq!(return_value(&created), Some(0));

    client.set_options(Vec::new());
    let listed = registry(&mut client, "EnumKey", "SOFTWARE\\WOW6432Node").await;
    let found = matches!(
        listed.get("sNames"),
        Some(Some(CimValue::Array(names))) if names.iter().any(|n| n.as_str() == Some(name.as_str()))
    );

    client.set_options(wow32);
    let deleted = registry(&mut client, "DeleteKey", &format!("SOFTWARE\\{name}")).await;
    assert_eq!(return_value(&deleted), Some(0));
    assert!(found, "{name} not in WOW6432Node");
    client.close().await.expect("close");
}

/// `New-NetFirewallRule -LocalPort 51433,51434`, disabled: the provider takes the ports as an array in the options.
#[tokio::test]
async fn firewall_rule_over_winrm() {
    let context = ironwmi_tokio::new_context()
        .with("Protocol", "TCP".into())
        .with("LocalPort", vec!["51433", "51434"].into());
    let ports = ["51433", "51434"].map(|port| Value::Text(port.into()));
    let class = "MSFT_NetFirewallRuleFilterByProtocolPort";
    creates_a_rule(context, class, "LocalPort", Value::Array(ports.to_vec())).await;
}

/// `New-NetFirewallRule -Program`, disabled.
#[tokio::test]
async fn firewall_rule_of_a_program_over_winrm() {
    const PROGRAM: &str = r"C:\ironwmi-test\none.exe";
    let context = ironwmi_tokio::new_context()
        .with("Protocol", "TCP".into())
        .with("Program", PROGRAM.into());
    let class = "MSFT_NetFirewallRuleFilterByApplication";
    creates_a_rule(context, class, "AppPath", Value::Text(PROGRAM.into())).await;
}

/// A rule with `context`, whose filter of the association has the value.
async fn creates_a_rule(context: ironwmi_tokio::WbemContext, association: &str, property: &str, expected: Value) {
    let (Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let credentials = Credentials::new(user, password);
    let client = WinRmClient::connect(&server, credentials, r"root\StandardCimv2").await;
    let mut client = client.expect("connect");
    let name = format!("ironwmi-winrm-{property}-{}", std::process::id());
    let text = |text: &str| Value::Text(text.into());
    let properties = [
        ("InstanceID", text(&name)),
        ("ElementName", text(&name)),
        ("Enabled", text("2")),
        ("Direction", text("1")),
        ("Action", text("2")),
        ("Profiles", text("0")),
    ];
    let created = client
        .with_context(Some(&context))
        .create("MSFT_NetFirewallRule", &properties)
        .await
        .expect("Create");
    let keys: Vec<(&str, &str)> = created
        .selectors
        .iter()
        .filter(|(n, _)| n != "__cimnamespace")
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    let class = "MSFT_NetFirewallRule";
    let filter = AssociationFilter {
        association_class: Some(association.into()),
        ..AssociationFilter::default()
    };
    let filters = client.associators(class, &keys, &filter).await;
    client.delete(class, &keys).await.expect("Delete");
    let filters = filters.expect("the filter");
    assert_eq!(filters[0].get(property), Some(&expected));
}

/// Line ends and tabs of a value reach Windows and come back as they are: it reads no character reference, and writes none.
#[tokio::test]
async fn control_characters_over_winrm() {
    let Some(mut client) = connect().await else { return };
    let name = format!("IRONWMI_TEXT_{}", std::process::id());
    let keys = [("Name", name.as_str()), ("UserName", "<SYSTEM>")];
    let text = "a\r\nb\nc\rd\te<&>\"' \u{e9}\u{4e2d}\u{1f600} ";
    client
        .create(
            "Win32_Environment",
            &[
                ("Name", Value::Text(name.clone())),
                ("UserName", Value::Text("<SYSTEM>".into())),
                ("VariableValue", Value::Text(text.into())),
            ],
        )
        .await
        .expect("create");
    let query = format!("SELECT * FROM Win32_Environment WHERE Name = '{name}'");
    let found = client.query(&query).await;
    client.delete("Win32_Environment", &keys).await.expect("delete");
    assert_eq!(found.expect("query")[0].text("VariableValue"), Some(text));
    client.close().await.expect("close");
}
