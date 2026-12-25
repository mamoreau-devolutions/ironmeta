//! WinRmClient against ironwmi-server on a local port: NTLM, message encryption, WS-Transfer,
//! WS-Enumeration, methods and events, with no Windows machine.

#[path = "common/loopback.rs"]
mod loopback;

use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{CimError, Fault, Instance, Value};
use ironwmi_tokio::{AuthPackage, CimStatus, Credentials, Error, WinRmClient};

const NAMESPACE: &str = "root\\cimv2";

const OPERATING_SYSTEM_CLASS: &str = r#"<CLASS NAME="Win32_OperatingSystem" SUPERCLASS="CIM_OperatingSystem">
<PROPERTY NAME="Caption" TYPE="string"></PROPERTY>
<PROPERTY NAME="LastBootUpTime" TYPE="datetime"></PROPERTY>
<PROPERTY NAME="NumberOfUsers" TYPE="uint32"></PROPERTY>
<PROPERTY.ARRAY NAME="MUILanguages" TYPE="string"></PROPERTY.ARRAY>
</CLASS>"#;

const PROCESS_CLASS: &str = r#"<CLASS NAME="Win32_Process" SUPERCLASS="CIM_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
<METHOD NAME="GetOwner" TYPE="uint32">
<PARAMETER NAME="User" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

fn process(name: &str, handle: &str) -> Instance {
    Instance::new("Win32_Process", "")
        .with("Name", Value::Text(name.into()))
        .with("Handle", Value::Text(handle.into()))
        .with("ProcessId", Value::Text(handle.into()))
}

async fn server() -> WinRmServer {
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_OperatingSystem", "")
            .with("Caption", Value::Text("ironwmi test OS".into()))
            .with("NumberOfUsers", Value::Text("3".into()))
            .with("MUILanguages", Value::Array(vec![Value::Text("en-US".into())]))
            .with(
                "LastBootUpTime",
                Value::DateTime("2026-12-20T08:45:29.557429-05:00".into()),
            ),
    );
    for i in 0..250 {
        repository.add(NAMESPACE, process(&format!("p{i}.exe"), &(1000 + i).to_string()));
    }
    repository.set_keys(NAMESPACE, "Win32_Environment", &["Name", "UserName"]);
    repository
        .add_class(NAMESPACE, OPERATING_SYSTEM_CLASS)
        .expect("class definition");
    repository
        .add_class(NAMESPACE, PROCESS_CLASS)
        .expect("class definition");
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "GetOwner",
        Box::new(|target, _| {
            let target = target.expect("an instance method");
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                (
                    "User".into(),
                    Value::Text(format!("owner-of-{}", target.text("Name").unwrap_or("?"))),
                ),
            ])
        }),
    );
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Terminate",
        Box::new(|_, _| {
            Err(Fault {
                code: "s:Receiver".into(),
                subcode: Some("w:InternalError".into()),
                reason: "The provider could not perform the operation.".into(),
                wsman_code: Some(0x8033_8102),
                message: None,
                cim_error: Some(Box::new(CimError {
                    status: CimStatus::NOT_SUPPORTED.0,
                    message_id: "HRESULT 0x80338102".into(),
                })),
            })
        }),
    );
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Create",
        Box::new(|target, input| {
            assert!(target.is_none(), "a static method");
            let Some(Value::Instance(startup)) = input.get("ProcessStartupInformation") else {
                return Ok(vec![("ReturnValue".into(), Value::Text("21".into()))]);
            };
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                (
                    "ProcessId".into(),
                    Value::Text(startup.text("PriorityClass").unwrap_or("?").into()),
                ),
            ])
        }),
    );
    WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("start the server")
}

async fn connect(server: &WinRmServer) -> WinRmClient {
    WinRmClient::connect_ntlm(
        &server.address().to_string(),
        Credentials::new("alice".to_owned(), "s3cret!".to_owned()),
        NAMESPACE,
    )
    .await
    .expect("connect")
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_is_refused() {
    let server = server().await;
    let result = WinRmClient::connect_ntlm(
        &server.address().to_string(),
        Credentials::new("alice".to_owned(), "wrong".to_owned()),
        NAMESPACE,
    )
    .await;
    assert!(
        matches!(&result, Err(Error::Http(e)) if e.hresult() == 0x8007_0005),
        "{result:?}"
    );

    let refused = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let result = WinRmClient::connect_ntlm(
        &refused.to_string(),
        Credentials::new("alice".to_owned(), "x".to_owned()),
        NAMESPACE,
    )
    .await;
    assert!(matches!(&result, Err(e) if e.hresult() == 0x8007_06BA), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn queries_and_get() {
    let server = server().await;
    let mut client = connect(&server).await;
    let os = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(os.len(), 1);
    assert_eq!(os[0].text("Caption"), Some("ironwmi test OS"));
    assert_eq!(os[0].text("LastBootUpTime"), Some("2026-12-20T08:45:29.557429-05:00"));

    // Several pages (100 per response by default).
    let all = client
        .query("SELECT * FROM Win32_Process")
        .await
        .expect("query processes");
    assert_eq!(all.len(), 250);
    client.set_batch_size(7);
    let names = client
        .query("SELECT Name FROM Win32_Process WHERE Handle = '1042'")
        .await
        .expect("projection");
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].class_name, None);
    assert_eq!(names[0].text("Name"), Some("p42.exe"));

    // The WQL the server evaluates: comparisons, LIKE, OR, NOT and parentheses.
    for (wql, expected) in [
        ("SELECT Name FROM Win32_Process WHERE ProcessId >= 1240", 10),
        ("SELECT Name FROM Win32_Process WHERE Name LIKE 'p1_.exe'", 10),
        (
            "SELECT Name FROM Win32_Process WHERE Name LIKE 'p2[0-4]%' AND NOT Name LIKE 'p2_.exe'",
            50,
        ),
        (
            "SELECT Name FROM Win32_Process WHERE (Handle = 1000 OR Handle = 1001) AND Name <> 'p1.exe'",
            1,
        ),
        (
            "SELECT Name FROM Win32_Process WHERE ExecutablePath IS NULL AND ProcessId < 1003",
            3,
        ),
    ] {
        assert_eq!(client.query(wql).await.expect(wql).len(), expected, "{wql}");
    }
    let invalid = client.query("SELECT * FROM Win32_Process WHERE (Name = 'x'").await;
    let Err(Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault))) = invalid else {
        panic!("{invalid:?}")
    };
    assert_eq!(fault.wsman_code, Some(0x8004_1017), "WBEM_E_INVALID_QUERY");

    let error = Error::WsMan(ironwmi_tokio::wsman::Error::Fault(fault));
    assert_eq!(error.cim_status(), CimStatus::INVALID_QUERY);
    assert_eq!(error.message_id(), "HRESULT 0x80041017");

    let one = client.get("Win32_Process", &[("Handle", "1100")]).await.expect("Get");
    assert_eq!(one.text("Name"), Some("p100.exe"));
    let missing = client.get("Win32_Process", &[("Handle", "1")]).await;
    let Err(error) = missing else { panic!("{missing:?}") };
    assert_eq!(error.hresult(), 0x8004_1002);
    assert_eq!(error.cim_status(), CimStatus::NOT_FOUND);

    // An error as the service of Windows gives it.
    let error = client
        .invoke("Win32_Process", &[("Handle", "1100")], "Terminate", &[])
        .await
        .expect_err("a method that fails");
    assert_eq!(error.cim_status(), CimStatus::NOT_SUPPORTED, "{error}");
    assert_eq!(error.message_id(), "HRESULT 0x80338102");
    assert_eq!(error.hresult(), 0x8033_8102);
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn methods() {
    let server = server().await;
    let mut client = connect(&server).await;
    let owner = client
        .invoke("Win32_Process", &[("Handle", "1007")], "GetOwner", &[])
        .await
        .expect("GetOwner");
    assert_eq!(owner.text("User"), Some("owner-of-p7.exe"));
    let startup = Instance::new(
        "Win32_ProcessStartup",
        ironwmi_tokio::wsman::wmi_resource_uri(NAMESPACE, "Win32_ProcessStartup"),
    )
    .with("PriorityClass", Value::Text("16384".into()));
    let created = client
        .invoke(
            "Win32_Process",
            &[],
            "Create",
            &[
                ("CommandLine", Value::Text("cmd.exe".into())),
                ("ProcessStartupInformation", Value::Instance(startup)),
            ],
        )
        .await
        .expect("Create");
    assert_eq!(
        created.text("ProcessId"),
        Some("16384"),
        "the embedded instance reached the handler"
    );
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn create_put_delete() {
    let server = server().await;
    let mut client = connect(&server).await;
    let reference = client
        .create(
            "Win32_Environment",
            &[
                ("Name", Value::Text("IRONWMI_TEST".into())),
                ("UserName", Value::Text("<SYSTEM>".into())),
                ("VariableValue", Value::Text("1".into())),
            ],
        )
        .await
        .expect("Create");
    let selectors: Vec<(&str, &str)> = reference
        .selectors
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    assert_eq!(selectors.len(), 2, "the declared keys");
    let updated = client
        .put(
            "Win32_Environment",
            &selectors,
            &[("VariableValue", Value::Text("2".into()))],
        )
        .await
        .expect("Put");
    assert_eq!(updated.text("VariableValue"), Some("2"));
    assert_eq!(
        client
            .get("Win32_Environment", &selectors)
            .await
            .expect("Get")
            .text("VariableValue"),
        Some("2")
    );
    client.delete("Win32_Environment", &selectors).await.expect("Delete");
    assert!(client.get("Win32_Environment", &selectors).await.is_err());
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn events() {
    let server = server().await;
    let mut client = connect(&server).await;
    let mut subscription = client
        .subscribe(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 \
             WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'",
        )
        .await
        .expect("Subscribe");
    assert!(
        client
            .next_events(&mut subscription, 10, 100)
            .await
            .expect("empty pull")
            .is_empty()
    );
    {
        let repository = server.repository();
        let mut repository = repository.lock().expect("repository");
        for name in ["notepad.exe", "cmd.exe"] {
            repository.raise_event(
                NAMESPACE,
                Instance::new("__InstanceCreationEvent", "")
                    .with("TargetInstance", Value::Instance(process(name, "77"))),
            );
        }
    }
    let events = client.next_events(&mut subscription, 10, 100).await.expect("pull");
    assert_eq!(events.len(), 1, "only the cmd.exe event matches");
    let Some(Value::Instance(target)) = events[0].get("TargetInstance") else {
        panic!("{:?}", events[0])
    };
    assert_eq!(target.text("Name"), Some("cmd.exe"));
    let mut stale = subscription.clone();
    client.unsubscribe(subscription).await.expect("Unsubscribe");
    assert!(client.next_events(&mut stale, 1, 100).await.is_err());
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn subscription_lifetime() {
    let server = server().await;
    let mut client = connect(&server).await;
    let query = "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'";
    let mut long = client.subscribe_expiring(query, Some(60_000)).await.expect("Subscribe");
    assert_eq!(long.expires_ms(), Some(60_000));
    // As WinRM: no renewal.
    let refused = client.renew(&mut long, 120_000).await.expect_err("Renew");
    assert!(refused.to_string().contains("UnableToRenew"), "{refused}");
    let mut lapsing = client.subscribe_expiring(query, Some(200)).await.expect("Subscribe");
    assert_eq!(
        client.subscribe(query).await.expect("Subscribe").expires_ms(),
        Some(600_000)
    );
    tokio::time::sleep(core::time::Duration::from_millis(400)).await;
    // The long subscription lives on; the short one ended.
    assert!(
        client
            .next_events(&mut long, 1, 50)
            .await
            .expect("pull within the lifetime")
            .is_empty()
    );
    assert!(client.next_events(&mut lapsing, 1, 50).await.is_err());
    client.unsubscribe(long).await.expect("Unsubscribe");
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn enumerate_options() {
    use ironwmi_tokio::wsman::request::{EnumerateOptions, EnumerationMode};
    let server = server().await;
    let mut client = connect(&server).await;
    // Not optimized, 100 at a time: a context first, then three pulls.
    let references = client
        .enumerate(
            "Win32_Process",
            &EnumerateOptions {
                max_elements: 100,
                optimize: false,
                mode: EnumerationMode::References,
                ..EnumerateOptions::default()
            },
        )
        .await
        .expect("EnumerateEPR");
    assert_eq!(references.len(), 250);
    assert!(
        references
            .iter()
            .all(|i| i.properties.is_empty() && i.class_name.as_deref() == Some("Win32_Process"))
    );
    assert_eq!(
        references[0].reference.as_ref().map(|r| r.to_path()).as_deref(),
        Some(r#"Win32_Process.Handle="1000""#)
    );
    let both = client
        .enumerate(
            "ignored",
            &EnumerateOptions {
                mode: EnumerationMode::ObjectsAndReferences,
                wql: Some("SELECT * FROM Win32_Process WHERE Name = 'p7.exe'".into()),
                ..EnumerateOptions::default()
            },
        )
        .await
        .expect("EnumerateObjectAndEPR");
    assert_eq!(both.len(), 1);
    assert_eq!(both[0].text("ProcessId"), Some("1007"));
    assert!(both[0].reference.is_some());

    // As WinRM: enumeration contexts do not expire.
    let refused = client
        .enumerate(
            "Win32_Process",
            &EnumerateOptions {
                expires_ms: Some(100),
                ..EnumerateOptions::default()
            },
        )
        .await
        .expect_err("n:Expires");
    assert!(refused.to_string().contains("UnsupportedFeature"), "{refused}");
    client.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn spnego_and_domain_user() {
    let server = server().await;
    for (user, package) in [("alice", AuthPackage::Negotiate), ("TEST\\alice", AuthPackage::Ntlm)] {
        let credentials = Credentials::new(user.to_owned(), "s3cret!".to_owned()).with_package(package);
        let mut client = WinRmClient::connect(&server.address().to_string(), credentials, NAMESPACE)
            .await
            .unwrap_or_else(|e| panic!("connect as {user} with {package:?}: {e}"));
        let os = client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .expect("query");
        assert_eq!(os[0].text("Caption"), Some("ironwmi test OS"));
        client.close().await.expect("close");
    }
    let other_domain = Credentials::new("OTHER\\alice".to_owned(), "s3cret!".to_owned());
    assert!(
        WinRmClient::connect_ntlm(&server.address().to_string(), other_domain, NAMESPACE)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn typed_values_from_class_definitions() {
    use ironwmi_tokio::wmio::CimValue;

    let server = server().await;
    let mut client = connect(&server).await;
    let schema = client.class_schema("win32_process").await.expect("class definition");
    assert_eq!(schema.keys().collect::<Vec<_>>(), ["Handle"]);
    let os = client
        .query_typed("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("typed query");
    let value = |name: &str| {
        os[0]
            .properties
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.clone())
    };
    assert_eq!(value("NumberOfUsers"), Some(CimValue::Uint32(3)));
    assert_eq!(
        value("LastBootUpTime"),
        Some(CimValue::DateTime("20261220084529.557429-300".into()))
    );
    assert_eq!(
        value("MUILanguages"),
        Some(CimValue::Array(vec![CimValue::String("en-US".into())])),
        "one-element array"
    );
    let output = client
        .invoke_typed("Win32_Process", &[("Handle", "1003")], "GetOwner", &[])
        .await
        .expect("typed method");
    assert_eq!(output[0], ("ReturnValue".to_owned(), Some(CimValue::Uint32(0))));
    assert_eq!(
        output[1],
        ("User".to_owned(), Some(CimValue::String("owner-of-p3.exe".into())))
    );
    let missing = client.class_schema("Win32_Nothing").await;
    assert!(missing.is_err());
    client.close().await.expect("close");
}

/// Association queries (DSP0227 8.2): services and their `Win32_DependentService` associations.
#[tokio::test(flavor = "multi_thread")]
async fn associations() {
    use ironwmi_tokio::wsman::{AssociationFilter, Reference};
    let service = |name: &str| Instance::new("Win32_Service", "").with("Name", Value::Text(name.into()));
    let reference = |class: &str, name: &str| Value::Reference(Reference::new(NAMESPACE, class, &[("Name", name)]));
    let dependency = |antecedent: &str, dependent: &str| {
        Instance::new("Win32_DependentService", "")
            .with("Antecedent", reference("Win32_Service", antecedent))
            .with("Dependent", reference("Win32_Service", dependent))
    };
    let mut repository = Repository::new();
    for name in ["Winmgmt", "RpcSs", "RpcEptMapper", "Other"] {
        repository.add(NAMESPACE, service(name));
    }
    repository.add(
        NAMESPACE,
        Instance::new("Win32_ComputerSystem", "").with("Name", Value::Text("HOST".into())),
    );
    repository.set_keys(NAMESPACE, "Win32_Service", &["Name"]);
    repository.add(NAMESPACE, dependency("RpcSs", "Winmgmt"));
    repository.add(NAMESPACE, dependency("RpcEptMapper", "RpcSs"));
    repository.add(NAMESPACE, dependency("Winmgmt", "Other"));
    repository.add(
        NAMESPACE,
        Instance::new("Win32_SystemServices", "")
            .with("GroupComponent", reference("Win32_ComputerSystem", "HOST"))
            .with("PartComponent", reference("Win32_Service", "Winmgmt")),
    );
    let server = WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("start the server");
    let mut client = connect(&server).await;
    let winmgmt = [("Name", "winmgmt")];
    let names = |instances: &[Instance]| {
        let mut names: Vec<String> = instances
            .iter()
            .map(|i| i.text("Name").unwrap_or_default().to_owned())
            .collect();
        names.sort();
        names
    };

    let all = client
        .associators("Win32_Service", &winmgmt, &AssociationFilter::default())
        .await
        .expect("associators");
    assert_eq!(names(&all), ["HOST", "Other", "RpcSs"]);
    let filter =
        |association: Option<&str>, role: Option<&str>, result_class: Option<&str>, result_role: Option<&str>| {
            AssociationFilter {
                association_class: association.map(Into::into),
                role: role.map(Into::into),
                result_class: result_class.map(Into::into),
                result_role: result_role.map(Into::into),
            }
        };
    let antecedents = client
        .associators(
            "Win32_Service",
            &winmgmt,
            &filter(Some("Win32_DependentService"), Some("Dependent"), None, None),
        )
        .await
        .expect("antecedents");
    assert_eq!(names(&antecedents), ["RpcSs"]);
    let dependents = client
        .associators("Win32_Service", &winmgmt, &filter(None, None, None, Some("Dependent")))
        .await
        .expect("dependents");
    assert_eq!(names(&dependents), ["Other"]);
    let systems = client
        .associators(
            "Win32_Service",
            &winmgmt,
            &filter(None, None, Some("Win32_ComputerSystem"), None),
        )
        .await
        .expect("computer systems");
    assert_eq!(systems[0].class_name.as_deref(), Some("Win32_ComputerSystem"));
    assert_eq!(systems.len(), 1);

    let references = client
        .references(
            "Win32_Service",
            &winmgmt,
            &filter(None, None, Some("Win32_DependentService"), None),
        )
        .await
        .expect("references");
    assert_eq!(references.len(), 2);
    assert!(
        references
            .iter()
            .all(|r| matches!(r.get("Antecedent"), Some(Value::Reference(_))))
    );
    let as_dependent = client
        .references("Win32_Service", &winmgmt, &filter(None, Some("Dependent"), None, None))
        .await
        .expect("references by role");
    assert_eq!(as_dependent.len(), 1);
    let Some(Value::Reference(antecedent)) = as_dependent[0].get("Antecedent") else {
        panic!("{as_dependent:?}");
    };
    assert_eq!(antecedent.to_path(), r#"Win32_Service.Name="RpcSs""#);

    // The same through WQL.
    let wql = client
        .query(r#"ASSOCIATORS OF {Win32_Service.Name="Winmgmt"} WHERE AssocClass = Win32_DependentService Role = Dependent"#)
        .await
        .expect("WQL associators");
    assert_eq!(names(&wql), ["RpcSs"]);
    let wql = client
        .query(r#"ASSOCIATORS OF {\\.\root\cimv2:Win32_Service="winmgmt"}"#)
        .await
        .expect("WQL associators, unnamed key");
    assert_eq!(names(&wql), ["HOST", "Other", "RpcSs"]);
    let wql = client
        .query(r#"REFERENCES OF {Win32_Service.Name="Winmgmt"} WHERE ResultClass = Win32_SystemServices"#)
        .await
        .expect("WQL references");
    assert_eq!(wql.len(), 1);
    assert!(client.query("ASSOCIATORS OF Win32_Service").await.is_err());

    let none = client
        .associators(
            "Win32_Service",
            &[("Name", "NoSuchService")],
            &AssociationFilter::default(),
        )
        .await
        .expect("no associators");
    assert!(none.is_empty());
}

/// Relays connections to `upstream`; once told to, gives `instead` for the next answer, or closes the connection.
async fn relay(
    upstream: std::net::SocketAddr,
    now: std::sync::Arc<std::sync::atomic::AtomicBool>,
    instead: Option<&'static str>,
) -> std::net::SocketAddr {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let now = std::sync::Arc::clone(&now);
            tokio::spawn(async move {
                let server = tokio::net::TcpStream::connect(upstream).await.expect("connect");
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                let up = tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
                let mut buffer = [0; 65536];
                while let Ok(n @ 1..) = from_server.read(&mut buffer).await {
                    let answer = match (now.swap(false, Ordering::SeqCst), instead) {
                        (true, None) => break,
                        (true, Some(instead)) => instead.as_bytes(),
                        (false, _) => &buffer[..n],
                    };
                    if to_client.write_all(answer).await.is_err() {
                        break;
                    }
                }
                up.abort();
            });
        }
    });
    address
}

/// The connection is lost after the server ran a method and before the client has the answer: the client reports
/// it, and does not run the method again.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_was_sent_is_not_sent_again() {
    let _limit = loopback::TimeLimit::start();
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let mut repository = Repository::new();
    repository
        .add_class(NAMESPACE, PROCESS_CLASS)
        .expect("class definition");
    let counter = Arc::clone(&calls);
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "Create",
        Box::new(move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(vec![("ReturnValue".into(), Value::Text("0".into()))])
        }),
    );
    let server = WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("start the server");

    // Closes the connection instead of relaying the next answer, once told to.
    let cut = Arc::new(AtomicBool::new(false));
    let address = relay(server.address(), Arc::clone(&cut), None).await;

    let mut client = WinRmClient::connect_ntlm(
        &address.to_string(),
        Credentials::new("alice".to_owned(), "s3cret!".to_owned()),
        NAMESPACE,
    )
    .await
    .expect("connect");
    let output = client.invoke("Win32_Process", &[], "Create", &[]).await.expect("call");
    assert_eq!(output.text("ReturnValue"), Some("0"));
    cut.store(true, Ordering::SeqCst);
    let lost = client.invoke("Win32_Process", &[], "Create", &[]).await;
    assert!(lost.is_err(), "{lost:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // The next request opens another connection.
    client.invoke("Win32_Process", &[], "Create", &[]).await.expect("call");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

/// Whatever comes instead of an encrypted answer, the next request goes on a new connection: the server may count one
/// message more or less than the client.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_with_an_unreadable_answer_is_replaced() {
    let _limit = loopback::TimeLimit::start();
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = server().await;
    for answer in [
        "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: multipart/encrypted\r\nContent-Length: 1\r\n\r\nx",
    ] {
        let replace = Arc::new(AtomicBool::new(false));
        let address = relay(server.address(), Arc::clone(&replace), Some(answer)).await;
        let mut client = WinRmClient::connect_ntlm(
            &address.to_string(),
            Credentials::new("alice".to_owned(), "s3cret!".to_owned()),
            NAMESPACE,
        )
        .await
        .expect("connect");
        replace.store(true, Ordering::SeqCst);
        let query = "SELECT * FROM Win32_OperatingSystem";
        assert!(client.query(query).await.is_err());
        assert_eq!(client.query(query).await.expect("on a new connection").len(), 1);
    }
}

/// Lost connections: the server drops idle connections and closes others after two requests; the client
/// opens and authenticates a new connection each time. A request that times out fails, the next one works.
#[tokio::test(flavor = "multi_thread")]
async fn reconnects() {
    // The server runs on a runtime of its own: the slow method handler blocks its thread.
    let (sender, receiver) = std::sync::mpsc::channel();
    // The method waits until the test drops the other end.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("server runtime");
        runtime.block_on(async move {
            let mut repository = Repository::new();
            repository.add(NAMESPACE, process("one.exe", "1"));
            repository.on_method(
                NAMESPACE,
                "Win32_Process",
                "Slow",
                Box::new(move |_, _| {
                    let _ = released.lock().unwrap().recv();
                    Ok(vec![("ReturnValue".into(), Value::Text("0".into()))])
                }),
            );
            let mut config = ServerConfig::with_user("alice", "s3cret!");
            // Long enough that a loaded machine does not leave a fresh connection idle that long between its
            // authentication and its first request (the client retries a lost request only once).
            config.idle_timeout = Some(std::time::Duration::from_secs(3));
            config.requests_per_connection = Some(2);
            let server = WinRmServer::start(config, repository).await.expect("start the server");
            sender.send(server.address()).expect("send the address");
            std::future::pending::<()>().await;
        });
    });
    let address = receiver.recv().expect("server address");
    let mut client = WinRmClient::connect_ntlm(
        &address.to_string(),
        Credentials::new("alice".to_owned(), "s3cret!".to_owned()),
        NAMESPACE,
    )
    .await
    .expect("connect");
    for round in 0..5 {
        let processes = client.query("SELECT * FROM Win32_Process").await.expect("query");
        assert_eq!(processes.len(), 1, "round {round}");
        if round == 2 {
            // Idle for longer than the server keeps the connection.
            tokio::time::sleep(std::time::Duration::from_millis(4500)).await;
        }
    }

    client.set_timeout(std::time::Duration::from_millis(400));
    let slow = client.invoke("Win32_Process", &[("Handle", "1")], "Slow", &[]).await;
    assert!(matches!(&slow, Err(Error::Timeout(_))), "{slow:?}");
    drop(release);
    client.set_timeout(std::time::Duration::from_secs(30));
    let processes = client
        .query("SELECT * FROM Win32_Process")
        .await
        .expect("query after a timeout");
    assert_eq!(processes.len(), 1);
}

/// `Identify` without credentials (no security profiles), then on the authenticated connection.
#[tokio::test(flavor = "multi_thread")]
async fn identify() {
    let server = server().await;
    let anonymous = ironwmi_tokio::identify(&server.address().to_string())
        .await
        .expect("unauthenticated Identify");
    assert_eq!(anonymous.product_vendor, "ironwmi");
    assert!(anonymous.security_profiles.is_empty());
    let mut client = connect(&server).await;
    let identity = client.identify().await.expect("Identify");
    assert_eq!(identity.security_profiles.len(), 2);
    assert_eq!(
        identity.protocol_versions,
        ["http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"]
    );
    // The connection still serves requests.
    assert_eq!(
        client
            .query("SELECT * FROM Win32_OperatingSystem")
            .await
            .expect("query")
            .len(),
        1
    );
}

/// `EnumerateObjectAndEPR`: each instance comes with its object path, from the keys of its class.
#[tokio::test(flavor = "multi_thread")]
async fn queries_with_references() {
    let server = server().await;
    let mut client = connect(&server).await;
    let processes = client
        .query_with_references("SELECT * FROM Win32_Process WHERE Handle = '1004'")
        .await
        .expect("query");
    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].text("Name"), Some("p4.exe"));
    assert_eq!(
        processes[0]
            .reference
            .as_ref()
            .map(ironwmi_tokio::wsman::Reference::to_path)
            .as_deref(),
        Some(r#"Win32_Process.Handle="1004""#)
    );
    // A projection has no class name, but its reference names the instance.
    let names = client
        .query_with_references("SELECT Name FROM Win32_Process WHERE Handle = '1005'")
        .await
        .expect("projection");
    assert_eq!(names[0].class_name, None);
    assert_eq!(
        names[0].reference.as_ref().unwrap().to_path(),
        r#"Win32_Process.Handle="1005""#
    );
    let os = client
        .query_with_references("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("singleton");
    assert_eq!(os[0].reference.as_ref().unwrap().to_path(), "Win32_OperatingSystem=@");
    // Paging keeps the references.
    let all = client
        .query_with_references("SELECT * FROM Win32_Process")
        .await
        .expect("all");
    assert_eq!(all.len(), 250);
    assert!(all.iter().all(|p| p.reference.is_some()));
    // Without the mode, no reference.
    let plain = client
        .query("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("plain");
    assert!(plain[0].reference.is_none());
}

/// A connection that holds what is written until it is flushed, as a WebSocket or TLS stream does (the gateway
/// hands such a stream to `serve_connection`): each response must be flushed, or the client waits forever.
#[tokio::test(flavor = "multi_thread")]
async fn responses_are_flushed() {
    use ironwmi_tokio::{UpstreamStream, WinRmConnector};

    let mut repository = Repository::new();
    repository.add(NAMESPACE, process("System", "4"));
    let config = ServerConfig::with_user("alice", "secret");
    let (near, far) = tokio::io::duplex(64 * 1024);
    // A large buffer: nothing reaches the client without a flush.
    let buffered = tokio::io::BufWriter::with_capacity(1 << 20, far);
    let service = std::sync::Arc::new(ironwmi_server::RepositoryService::new(repository));
    tokio::spawn(async move {
        let _ = ironwmi_server::serve_connection(buffered, &config, service.as_ref(), None).await;
    });
    let connector = WinRmConnector::http(
        "winrm.test",
        Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm),
    );
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        connector.connect_over(UpstreamStream::plain(near), NAMESPACE),
    )
    .await
    .expect("the server's responses reach the client");
    let mut client = connected.expect("authenticate");
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 1);
}

/// The client flushes each request: over a stream that buffers writes (a gateway's tunnel), an unflushed
/// request never leaves.
#[tokio::test]
async fn requests_are_flushed() {
    use ironwmi_tokio::{UpstreamStream, WinRmConnector};

    let mut repository = Repository::new();
    repository.add(NAMESPACE, process("System", "4"));
    let config = ServerConfig::with_user("alice", "secret");
    let (near, far) = tokio::io::duplex(64 * 1024);
    let service = std::sync::Arc::new(ironwmi_server::RepositoryService::new(repository));
    tokio::spawn(async move {
        let _ = ironwmi_server::serve_connection(far, &config, service.as_ref(), None).await;
    });
    // A large buffer: nothing reaches the server without a flush.
    let buffered = tokio::io::BufWriter::with_capacity(1 << 20, near);
    let connector = WinRmConnector::http(
        "winrm.test",
        Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm),
    );
    let query = async {
        let mut client = connector
            .connect_over(UpstreamStream::plain(buffered), NAMESPACE)
            .await?;
        client.query("SELECT * FROM Win32_Process").await
    };
    let processes = tokio::time::timeout(std::time::Duration::from_secs(10), query)
        .await
        .expect("the client's requests reach the server")
        .expect("query");
    assert_eq!(processes.len(), 1);
}

/// A call that its caller dropped, on a timeout for example, used to leave its reply on the connection, to be read
/// as the reply of the next call; the client now opens a new connection instead.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_call_does_not_answer_the_next_one() {
    let mut repository = Repository::new();
    let answer = |value: &str| Ok(vec![("ReturnValue".into(), Value::Text(value.into()))]);
    let (called, mut calls) = tokio::sync::mpsc::unbounded_channel();
    // The method waits until the test drops the other end.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    repository.on_method(
        "root/cimv2",
        "Timing",
        "Slow",
        Box::new(move |_, _| {
            called.send(()).unwrap();
            let _ = tokio::task::block_in_place(|| released.lock().unwrap().recv());
            answer("slow")
        }),
    );
    repository.on_method("root/cimv2", "Timing", "Fast", Box::new(move |_, _| answer("fast")));
    let server = WinRmServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .unwrap();
    let mut client = connect(&server).await;
    tokio::select! {
        answer = client.invoke("Timing", &[], "Slow", &[]) => panic!("{answer:?}"),
        call = calls.recv() => assert!(call.is_some()),
    }
    drop(release);
    let fast = client.invoke("Timing", &[], "Fast", &[]).await.unwrap();
    assert_eq!(fast.text("ReturnValue"), Some("fast"));
}

/// An event used to go to the first subscription that pulled it, and to stay for subscriptions created after it
/// was raised: every matching subscription gets it now, and only those that existed when it was raised.
#[tokio::test(flavor = "multi_thread")]
async fn every_subscription_gets_each_event_once() {
    let server = server().await;
    let query = "SELECT * FROM __InstanceCreationEvent WITHIN 1";
    let mut first = connect(&server).await;
    let mut second = connect(&server).await;
    let mut a = first.subscribe(query).await.expect("subscribe");
    let mut b = second.subscribe(query).await.expect("subscribe");
    let raise = |name: &str| {
        let repository = server.repository();
        repository.lock().expect("repository").raise_event(
            NAMESPACE,
            Instance::new("__InstanceCreationEvent", "").with("TargetInstance", Value::Instance(process(name, "1"))),
        );
    };
    raise("one.exe");
    assert_eq!(first.next_events(&mut a, 10, 100).await.expect("pull").len(), 1);
    assert_eq!(second.next_events(&mut b, 10, 100).await.expect("pull").len(), 1);
    assert!(
        first.next_events(&mut a, 10, 100).await.expect("pull").is_empty(),
        "once"
    );
    let mut late = connect(&server).await;
    let mut c = late.subscribe(query).await.expect("subscribe");
    assert!(
        late.next_events(&mut c, 10, 100).await.expect("pull").is_empty(),
        "raised before"
    );
    raise("two.exe");
    assert_eq!(late.next_events(&mut c, 10, 100).await.expect("pull").len(), 1);
}

/// The domain of an account may be left out, but it is not another one, with and without SPNEGO.
#[tokio::test(flavor = "multi_thread")]
async fn accounts_with_and_without_a_domain() {
    let server = server().await;
    for package in [AuthPackage::Negotiate, AuthPackage::Ntlm] {
        for (user, may) in [
            ("alice", true),
            ("TEST\\alice", true),
            ("OTHER\\alice", false),
            ("nobody", false),
            ("TEST\\nobody", false),
        ] {
            let credentials = Credentials::new(user, "s3cret!").with_package(package);
            let client = WinRmClient::connect(&server.address().to_string(), credentials, NAMESPACE).await;
            assert_eq!(client.is_ok(), may, "{user} with {package:?}: {:?}", client.err());
        }
    }
}
