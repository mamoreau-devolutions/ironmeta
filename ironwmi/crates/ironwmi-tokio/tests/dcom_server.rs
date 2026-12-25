//! WmiClient (WMI over DCOM) against ironwmi-server's DCOM side on a local port: login, queries, objects,
//! classes, methods, instances, namespaces, semisynchronous calls and events, with no Windows machine.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ironmsrpc_tokio::{ByteStream, Connecting, Connector};
use ironwmi_tokio::connector::Poll;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use ironwmi_server::wsman::{Instance, Reference, Value};
use ironwmi_server::{Repository, ServerConfig, WmiDcomServer};
use ironwmi_tokio::connector::{ClassEnum, InstanceEnum, Login, NotificationQuery, PutClass, PutInstance, Query};
use ironwmi_tokio::pdu::{WbemStatus, flags};
use ironwmi_tokio::wmio::{AssociationQuery, CimBaseType, CimType, CimValue, ClassType, InstanceType, ObjectBlock};
use ironwmi_tokio::{AuthPackage, CimStatus, Credentials, DcomClient, Error, Timeouts, WmiClient};

const NAMESPACE: &str = "root\\cimv2";

const PROCESS_CLASS: &str = r#"<CLASS NAME="Win32_Process" SUPERCLASS="CIM_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
<PROPERTY NAME="CreationDate" TYPE="datetime"></PROPERTY>
<METHOD NAME="GetOwner" TYPE="uint32">
<PARAMETER NAME="User" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
<METHOD NAME="Create" TYPE="uint32">
<QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
<PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

const LINK_CLASS: &str = r#"<CLASS NAME="Test_Link">
<PROPERTY NAME="Id" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY.REFERENCE NAME="Target" REFERENCECLASS="Win32_Process"></PROPERTY.REFERENCE>
<PROPERTY NAME="Snapshot" TYPE="string"><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Win32_Process</VALUE></QUALIFIER></PROPERTY>
<PROPERTY.ARRAY NAME="Tags" TYPE="string"></PROPERTY.ARRAY>
<METHOD NAME="Run" TYPE="uint32">
<PARAMETER NAME="Argument" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="Count" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
<PARAMETER NAME="Result" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
</METHOD>
</CLASS>"#;

fn process(name: &str, id: u32) -> Instance {
    Instance::new("Win32_Process", "")
        .with("Handle", Value::Text(id.to_string()))
        .with("Name", Value::Text(name.into()))
        .with("ProcessId", Value::Text(id.to_string()))
        .with(
            "CreationDate",
            Value::DateTime("2026-12-20T08:45:29.557429-05:00".into()),
        )
}

fn repository() -> Repository {
    let mut repository = Repository::new();
    for i in 0..25 {
        repository.add(NAMESPACE, process(&format!("p{i}.exe"), 1000 + i));
    }
    repository
        .add_class(NAMESPACE, PROCESS_CLASS)
        .expect("class definition");
    repository.add_class(NAMESPACE, LINK_CLASS).expect("class definition");
    repository.set_keys(NAMESPACE, "Win32_Environment", &["Name", "UserName"]);
    repository.add(
        "root\\cimv2\\security",
        Instance::new("Win32_Tpm", "").with("IsEnabled_InitialValue", Value::Text("true".into())),
    );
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
        "Create",
        Box::new(|target, input| {
            assert!(target.is_none(), "a static method");
            let id = if input.text("CommandLine") == Some("notepad.exe") {
                "4242"
            } else {
                "0"
            };
            Ok(vec![
                ("ReturnValue".into(), Value::Text("0".into())),
                ("ProcessId".into(), Value::Text(id.into())),
            ])
        }),
    );
    repository
}

fn credentials(password: &str) -> Credentials {
    let mut credentials = Credentials::new("TEST\\alice", password);
    credentials.package = AuthPackage::Ntlm;
    credentials
}

async fn connect(server: &WmiDcomServer, namespace: &str) -> ironwmi_tokio::Result<WmiClient> {
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!"))
        .with_spn("host/testserver")
        .with_connector(server.connector());
    WmiClient::connect_with(dcom, Login::new(namespace)).await
}

async fn server() -> WmiDcomServer {
    WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository())
        .await
        .expect("server")
}

/// The other tests are in memory, but for the connections to sinks, which the server opens.
#[tokio::test]
async fn over_tcp() {
    let server = server().await;
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!"))
        .with_spn("host/testserver")
        .with_resolver_port(server.address().port());
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("login");
    assert_eq!(client.instances("Win32_Process").await.expect("instances").len(), 25);
    client.close().await.expect("close");
}

#[tokio::test]
async fn queries_objects_and_classes() {
    let server = server().await;
    let client = connect(&server, "//./root/cimv2").await.expect("login");

    // ExecQuery, paged through IEnumWbemClassObject::Next (no smart enumerator).
    let all = client
        .query_instances("SELECT * FROM Win32_Process")
        .await
        .expect("query");
    assert_eq!(all.len(), 25);
    let first = &all[0];
    assert_eq!(first.class_name(), "Win32_Process");
    assert_eq!(first.get("Name"), Some(&CimValue::String("p0.exe".into())));
    assert_eq!(first.get("ProcessId"), Some(&CimValue::Uint32(1000)));
    assert_eq!(
        first.get("CreationDate"),
        Some(&CimValue::DateTime("20261220084529.557429-300".into()))
    );

    let some = client
        .query_instances("SELECT Name FROM Win32_Process WHERE ProcessId >= 1020 AND Name LIKE 'p2%'")
        .await
        .expect("filtered query");
    let names: Vec<_> = some.iter().filter_map(|i| i.get("Name").cloned()).collect();
    assert_eq!(
        names,
        (20..25)
            .map(|i| CimValue::String(format!("p{i}.exe")))
            .collect::<Vec<_>>()
    );

    let error = client.query("SELECT FROM").await.expect_err("invalid WQL");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_QUERY));

    // CreateInstanceEnum.
    assert_eq!(client.instances("Win32_Process").await.expect("instances").len(), 25);

    // GetObject: an instance, a class, a missing instance.
    let instance = client
        .get_instance("Win32_Process.Handle=\"1007\"")
        .await
        .expect("instance");
    assert_eq!(instance.get("Name"), Some(&CimValue::String("p7.exe".into())));
    let unnamed = client
        .get_instance("Win32_Process=\"1008\"")
        .await
        .expect("unnamed key");
    assert_eq!(unnamed.get("Name"), Some(&CimValue::String("p8.exe".into())));
    let class = client.get_class("Win32_Process").await.expect("class");
    assert_eq!(class.name(), Some("Win32_Process"));
    assert!(class.method("GetOwner").is_some());
    let error = client
        .get_instance("Win32_Process.Handle=\"1\"")
        .await
        .expect_err("missing");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));

    // CreateClassEnum.
    let classes = client.classes("").await.expect("classes");
    assert!(classes.iter().any(|c| c.name() == Some("Win32_Process")));

    client.close().await.expect("close");
}

#[tokio::test]
async fn methods_instances_and_namespaces() {
    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");

    // ExecMethod on an instance and on the class, typed by the class's signatures.
    let output = client
        .call_method("Win32_Process.Handle=\"1003\"", "GetOwner", [])
        .await
        .expect("GetOwner")
        .expect("output");
    assert_eq!(output.get("ReturnValue"), Some(&CimValue::Uint32(0)));
    assert_eq!(output.get("User"), Some(&CimValue::String("owner-of-p3.exe".into())));
    let output = client
        .call_method(
            "Win32_Process",
            "Create",
            [("CommandLine", CimValue::String("notepad.exe".into()))],
        )
        .await
        .expect("Create")
        .expect("output");
    assert_eq!(output.get("ProcessId"), Some(&CimValue::Uint32(4242)));
    // Full paths, whose server can have dots.
    for server in [".", "server.example.com", "192.0.2.1"] {
        let path = format!("\\\\{server}\\{NAMESPACE}:Win32_Process.Handle=\"1003\"");
        let output = client
            .call_method(&path, "GetOwner", [])
            .await
            .unwrap_or_else(|error| panic!("{path}: {error}"))
            .expect("output");
        assert_eq!(output.get("User"), Some(&CimValue::String("owner-of-p3.exe".into())));
    }
    client.call_method(" ", "GetOwner", []).await.expect_err("no class");
    let error = client
        .exec_method("Win32_Process", "Terminate", None)
        .await
        .expect_err("no such method");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_METHOD));

    // PutInstance and DeleteInstance.
    let mut variable = client.get_class("Win32_Process").await.expect("class").spawn_instance();
    variable.set("Handle", CimValue::String("77".into())).unwrap();
    variable.set("Name", CimValue::String("new.exe".into())).unwrap();
    let create = |instance, flags| PutInstance {
        flags,
        ..PutInstance::new(instance)
    };
    client
        .put_instance(&create(variable.clone(), flags::CREATE_ONLY))
        .await
        .expect("create");
    let error = client
        .put_instance(&create(variable.clone(), flags::CREATE_ONLY))
        .await
        .expect_err("exists");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_ALREADY_EXISTS));
    variable.set("Name", CimValue::String("renamed.exe".into())).unwrap();
    client
        .put_instance(&create(variable.clone(), flags::UPDATE_ONLY))
        .await
        .expect("update");
    let updated = client
        .get_instance("Win32_Process.Handle=\"77\"")
        .await
        .expect("updated");
    assert_eq!(updated.get("Name"), Some(&CimValue::String("renamed.exe".into())));
    client
        .delete_instance("Win32_Process.Handle=\"77\"")
        .await
        .expect("delete");
    let error = client
        .put_instance(&create(variable, flags::UPDATE_ONLY))
        .await
        .expect_err("missing");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    let error = client
        .delete_instance("Win32_Process.Handle=\"77\"")
        .await
        .expect_err("deleted");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));

    // __NAMESPACE and OpenNamespace (relative to the current namespace).
    let children = client
        .query_instances("SELECT Name FROM __NAMESPACE")
        .await
        .expect("namespaces");
    let names: Vec<_> = children.iter().filter_map(|c| c.get("Name").cloned()).collect();
    assert_eq!(names, vec![CimValue::String("security".into())]);
    let security = client.open_namespace("security").await.expect("open");
    assert_eq!(security.instances("Win32_Tpm").await.expect("instances").len(), 1);
    let error = client.open_namespace("nowhere").await.expect_err("missing namespace");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_NAMESPACE));

    // Semisynchronous OpenNamespace: IWbemCallResult::GetResultServices.
    let pending = client.open_namespace_semisync("security").await.expect("open");
    let Poll::Ready(security) = pending.client(-1).await.expect("services") else {
        panic!("not ready");
    };
    pending.release().await.expect("release");
    assert_eq!(security.namespace(), "root\\cimv2\\security");
    assert_eq!(security.instances("Win32_Tpm").await.expect("instances").len(), 1);
    let pending = client.open_namespace_semisync("nowhere").await.expect("call result");
    let error = pending.client(-1).await.expect_err("missing namespace");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_NAMESPACE));
    pending.release().await.expect("release");

    // Login to a namespace the repository does not have.
    let error = connect(&server, "root\\nowhere").await.expect_err("missing namespace");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_NAMESPACE));
}

/// From the objects that a query gave, without writing their paths.
#[tokio::test]
async fn associations() {
    let server = server().await;
    let link = |id: &str, class: &str, process: &str| {
        let reference =
            |handle: &str| Value::Reference(Reference::new(NAMESPACE, "Win32_Process", &[("Handle", handle)]));
        Instance::new(class, "")
            .with("Id", Value::Text(id.into()))
            .with("Parent", reference("1003"))
            .with("Child", reference(process))
    };
    {
        let repository = server.repository();
        let mut repository = repository.lock().expect("repository");
        repository.add(NAMESPACE, link("1", "Test_Child", "1004"));
        repository.add(NAMESPACE, link("2", "Test_Friend", "1005"));
    }
    let client = connect(&server, NAMESPACE).await.expect("login");
    let process = client
        .get_instance("Win32_Process.Handle=\"1003\"")
        .await
        .expect("object");
    let handles = |objects: Vec<InstanceType>| {
        let mut handles: Vec<_> = objects
            .iter()
            .filter_map(|o| Some(o.get("Handle")?.as_str()?.to_owned()))
            .collect();
        handles.sort();
        handles
    };
    let all = client.associators(&process, None, None).await.expect("associators");
    assert_eq!(handles(all), ["1004", "1005"]);
    let children = client
        .associators(&process, Some("Test_Child"), Some("Win32_Process"))
        .await;
    let children = children.expect("associators");
    assert_eq!(children.len(), 1);
    // Back from the child.
    let parents = client.associators(&children[0], Some("Test_Child"), None).await;
    assert_eq!(handles(parents.expect("associators")), ["1003"]);
    let query = AssociationQuery::associators("Win32_Process.Handle=\"1003\"").role("Child");
    assert_eq!(client.query_associations(&query).await.expect("associators").len(), 0);

    assert_eq!(client.references(&process, None).await.expect("references").len(), 2);
    let links = client
        .references(&process, Some("Test_Friend"))
        .await
        .expect("references");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].get("Id"), Some(&CimValue::String("2".into())));

    client
        .associators(&process, Some("Test_Child ResultClass=X"), None)
        .await
        .expect_err("not a name");
    // Without its key, the object has no path.
    let partial = client
        .query_instances("SELECT Name FROM Win32_Process")
        .await
        .expect("query");
    client.references(&partial[0], None).await.expect_err("no path");
}

#[tokio::test]
async fn semisynchronous_calls() {
    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");

    let pending = client
        .get_object_semisync("Win32_Process.Handle=\"1004\"")
        .await
        .expect("GetObject");
    assert_eq!(
        pending.status(0).await.expect("status"),
        Poll::Ready(WbemStatus::WBEM_S_NO_ERROR)
    );
    let Poll::Ready(Some(object)) = pending.object(0).await.expect("object") else {
        panic!("no object");
    };
    let instance = object.object.as_instance().expect("an instance");
    assert_eq!(instance.get("Name"), Some(&CimValue::String("p4.exe".into())));
    pending.release().await.expect("release");

    let pending = client
        .get_object_semisync("Win32_Process.Handle=\"5\"")
        .await
        .expect("GetObject");
    // The operation failed: the call result returns its status as the error.
    let error = pending.status(0).await.expect_err("missing");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    pending.release().await.expect("release");

    let pending = client
        .delete_instance_semisync("Win32_Process.Handle=\"1024\"")
        .await
        .expect("DeleteInstance");
    assert_eq!(
        pending.status(0).await.expect("status"),
        Poll::Ready(WbemStatus::WBEM_S_NO_ERROR)
    );
    pending.release().await.expect("release");
    assert_eq!(client.instances("Win32_Process").await.expect("instances").len(), 24);

    // PutInstance gives the path of the instance it wrote, as Windows does, and its failure as the error.
    let mut instance = client.get_class("Win32_Process").await.expect("class").spawn_instance();
    instance.set("Handle", CimValue::String("2000".into())).unwrap();
    instance.set("Name", CimValue::String("later.exe".into())).unwrap();
    let put = |flags| PutInstance {
        flags,
        ..PutInstance::new(instance.clone())
    };
    let pending = client
        .put_instance_semisync(&put(flags::CREATE_ONLY))
        .await
        .expect("PutInstance");
    assert_eq!(
        pending.string(0).await.expect("path"),
        Poll::Ready("Win32_Process.Handle=\"2000\"".to_owned())
    );
    pending.release().await.expect("release");
    let pending = client
        .put_instance_semisync(&put(flags::CREATE_ONLY))
        .await
        .expect("PutInstance");
    let error = pending.string(0).await.expect_err("exists");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_ALREADY_EXISTS));
    pending.release().await.expect("release");
}

#[tokio::test]
async fn events() {
    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");
    let mut subscription = client
        .exec_notification_query(&NotificationQuery::new(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
        ))
        .await
        .expect("subscribe");
    assert!(
        subscription
            .next_events(10, 100)
            .await
            .expect("no events yet")
            .is_empty()
    );

    let repository = server.repository();
    repository.lock().unwrap().raise_event(
        NAMESPACE,
        Instance::new("__InstanceCreationEvent", "")
            .with("TargetInstance", Value::Instance(process("started.exe", 5000))),
    );
    // An event of another namespace is not delivered.
    repository.lock().unwrap().raise_event(
        "root\\cimv2\\security",
        Instance::new("__InstanceCreationEvent", "")
            .with("TargetInstance", Value::Instance(process("elsewhere.exe", 5001))),
    );
    let events = subscription.next_events(10, 100).await.expect("events");
    assert_eq!(events.len(), 1);
    let event = events[0].object.as_instance().expect("an instance");
    assert_eq!(event.class_name(), "__InstanceCreationEvent");
    let Some(CimValue::Object(target)) = event.get("TargetInstance") else {
        panic!("no TargetInstance: {event:?}");
    };
    let target = target.as_instance().expect("an embedded instance");
    assert_eq!(target.get("Name"), Some(&CimValue::String("started.exe".into())));
    assert_eq!(target.get("ProcessId"), Some(&CimValue::Uint32(5000)));
    subscription.close().await.expect("close");

    // The objects of the closed client are released.
    client.close().await.expect("close");
    assert_eq!(server.live_objects(), 0, "{:?}", server.stats());
}

#[tokio::test]
async fn wrong_password() {
    let server = server().await;
    let dcom = DcomClient::new("127.0.0.1", credentials("wrong"))
        .with_spn("host/testserver")
        .with_connector(server.connector());
    let error = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect_err("refused");
    assert_eq!(error.hresult(), 0x8007_0005, "{error}");
}

/// A server that does not answer fails the call, not the connection.
#[tokio::test(flavor = "multi_thread")]
async fn timeouts() {
    let mut repository = repository();
    // The method waits until the test drops the other end.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    repository.on_method(
        NAMESPACE,
        "Win32_Process",
        "GetOwner",
        Box::new(move |_, _| {
            let _ = released.lock().unwrap().recv();
            Ok(vec![("ReturnValue".into(), Value::Text("0".into()))])
        }),
    );
    let server = WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server");
    let mut client = connect(&server, NAMESPACE).await.expect("connect");
    client.set_request_timeout(Some(Duration::from_millis(200)));
    let path = r#"Win32_Process.Handle="1000""#;
    let error = client.exec_method(path, "GetOwner", None).await.expect_err("too slow");
    assert!(matches!(error, Error::Timeout(_)), "{error}");
    assert_eq!(error.hresult(), 0x8007_05B4);
    drop(release);

    client.set_request_timeout(Some(Duration::from_secs(30)));
    client.exec_method(path, "GetOwner", None).await.expect("in time");
    assert!(client.get_instance(path).await.is_ok());

    // The time that the server is asked to wait is not counted.
    client.set_request_timeout(Some(Duration::from_secs(3)));
    let mut events = client
        .exec_notification_query(&NotificationQuery::new(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
        ))
        .await
        .expect("subscribe");
    assert!(events.next_events(1, 3500).await.expect("no event yet").is_empty());

    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dcom =
        DcomClient::new("127.0.0.1", credentials("s3cret!")).with_resolver_port(silent.local_addr().unwrap().port());
    let timeouts = Timeouts::new(Some(Duration::from_millis(200)), None);
    let error = WmiClient::connect_with_timeouts(dcom, Login::new(NAMESPACE), timeouts)
        .await
        .expect_err("nobody answers");
    assert_eq!(error.hresult(), 0x8007_06BA, "{error}");
}

/// Failures have the codes that Windows' own client gives.
#[tokio::test]
async fn error_codes() {
    let server = server().await;
    let error = connect(&server, "root\\nope").await.expect_err("no namespace");
    assert_eq!(error.hresult(), WbemStatus::WBEM_E_INVALID_NAMESPACE.0, "{error}");
    assert_eq!(error.cim_status(), CimStatus::INVALID_NAMESPACE);
    assert_eq!(error.message_id(), "HRESULT 0x8004100e");
    let client = connect(&server, NAMESPACE).await.unwrap();
    for query in ["SELECT * FROM Win32_Nope", "ASSOCIATORS OF {Win32_Nope.Handle='4'}"] {
        let error = client.query_instances(query).await.expect_err("no class");
        assert_eq!(error.cim_status(), CimStatus::INVALID_CLASS);
        assert_eq!(error.message_id(), "HRESULT 0x80041010");
    }

    let refused = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_resolver_port(refused.port());
    let error = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect_err("nobody listens");
    assert_eq!(error.hresult(), 0x8007_06BA, "{error}");
}

fn names(page: &ironwmi_tokio::connector::Page) -> Vec<String> {
    page.objects
        .iter()
        .filter_map(|o| o.object.as_instance()?.get("Name")?.as_str().map(str::to_owned))
        .collect()
}

/// The network-optimized enumerator, and the standard one, page the same results.
#[tokio::test]
async fn smart_and_standard_enumerators() {
    let server = server().await;
    let mut client = connect(&server, NAMESPACE).await.expect("login");
    let query = Query::new("SELECT Name FROM Win32_Process");
    let mut smart = client.exec_query(&query, 10).await.expect("query");
    assert!(smart.is_smart());
    let mut smart_names = Vec::new();
    while let Some(page) = smart.next_page().await.expect("page") {
        smart_names.extend(names(&page));
    }
    client.set_smart_enum(false);
    let mut standard = client.exec_query(&query, 10).await.expect("query");
    assert!(!standard.is_smart());
    let mut standard_names = Vec::new();
    while let Some(page) = standard.next_page().await.expect("page") {
        standard_names.extend(names(&page));
    }
    assert_eq!(smart_names.len(), 25);
    assert_eq!(smart_names, standard_names);
    client.close().await.expect("close");
    assert_eq!(server.live_objects(), 0, "{:?}", server.stats());
}

/// `Reset`, `Skip` and `Clone`, refused on a forward-only enumerator.
#[tokio::test]
async fn reset_skip_and_clone() {
    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");
    let rewindable = Query {
        flags: flags::RETURN_IMMEDIATELY,
        ..Query::new("SELECT Name FROM Win32_Process")
    };
    for smart in [true, false] {
        let mut client = connect(&server, NAMESPACE).await.expect("login");
        client.set_smart_enum(smart);
        let mut results = client.exec_query(&rewindable, 5).await.expect("query");
        assert_eq!(results.is_smart(), smart);
        let first = results.next_page().await.unwrap().unwrap();
        assert_eq!(names(&first), ["p0.exe", "p1.exe", "p2.exe", "p3.exe", "p4.exe"]);
        assert_eq!(results.skip(3, 0).await.expect("skip"), WbemStatus::WBEM_S_NO_ERROR);
        let mut copy = results.try_clone().await.expect("clone");
        assert_eq!(names(&results.next_page().await.unwrap().unwrap())[0], "p8.exe");
        // The copy is at the position of the clone, and pages on its own.
        assert_eq!(names(&copy.next_page().await.unwrap().unwrap())[0], "p8.exe");
        copy.close().await.expect("close the copy");
        results.reset().await.expect("reset");
        assert_eq!(names(&results.next_page().await.unwrap().unwrap()), names(&first));
        assert_eq!(results.skip(100, 0).await.expect("skip"), WbemStatus::WBEM_S_FALSE);
        assert!(results.next_page().await.unwrap().unwrap().objects.is_empty());
        client.close().await.expect("close");
    }

    let mut forward = client
        .exec_query(&Query::new("SELECT Name FROM Win32_Process"), 5)
        .await
        .expect("query");
    let error = forward.reset().await.expect_err("forward-only");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_OPERATION));
    let error = forward.try_clone().await.expect_err("forward-only");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_OPERATION));
    assert_eq!(forward.skip(2, 0).await.expect("skip"), WbemStatus::WBEM_S_NO_ERROR);
    assert_eq!(names(&forward.next_page().await.unwrap().unwrap())[0], "p2.exe");
    forward.close().await.expect("close");
    client.close().await.expect("close");
    assert_eq!(server.live_objects(), 0, "{:?}", server.stats());
}

/// A property: name, type and `CIMTYPE` qualifier.
type PropertyShape = (String, CimType, Option<CimValue>);
/// A method: name, input and output parameter names.
type MethodShape = (String, Vec<String>, Vec<String>);

/// The shape of a class: its properties and its methods' parameters.
fn shape(class: &ClassType) -> (Vec<PropertyShape>, Vec<MethodShape>) {
    let mut properties: Vec<_> = class
        .current
        .class
        .properties
        .iter()
        .map(|p| {
            let cim_type = p
                .qualifiers
                .iter()
                .find(|q| q.name == "CIMTYPE")
                .map(|q| q.value.clone());
            (p.name.clone(), p.cim_type, cim_type)
        })
        .collect();
    properties.sort_by(|a, b| a.0.cmp(&b.0));
    let names = |block: &Option<ObjectBlock>| -> Vec<String> {
        let mut names: Vec<String> = block
            .as_ref()
            .and_then(ObjectBlock::as_class)
            .map(|c| c.current.class.properties.iter().map(|p| p.name.clone()).collect())
            .unwrap_or_default();
        names.sort();
        names
    };
    let methods = class
        .current
        .methods
        .iter()
        .map(|m| (m.name.clone(), names(&m.input), names(&m.output)))
        .collect();
    (properties, methods)
}

fn renamed(class: &ClassType, name: &str, superclass: Option<&str>) -> ClassType {
    let mut block = ObjectBlock::class(class.clone());
    block.clear_encodings();
    let mut class = block.as_class().expect("a class").clone();
    class.current.class.name = Some(name.to_owned());
    class.current.class.derivation = superclass.map(str::to_owned).into_iter().collect();
    class
}

/// `PutClass` stores a class that reads back the same, `DeleteClass` removes it with its subclasses and
/// their instances.
#[tokio::test]
async fn put_and_delete_classes() {
    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");
    let link = client.get_class("Test_Link").await.expect("class");
    let (properties, methods) = shape(&link);
    assert!(properties.contains(&(
        "Target".into(),
        CimBaseType::Reference.into(),
        Some(CimValue::String("ref:Win32_Process".into()))
    )));
    assert!(properties.contains(&(
        "Snapshot".into(),
        CimBaseType::Object.into(),
        Some(CimValue::String("object:Win32_Process".into()))
    )));
    assert_eq!(
        methods,
        [(
            "Run".to_owned(),
            vec!["Argument".to_owned(), "Count".to_owned()],
            vec!["Count".to_owned(), "Result".to_owned(), "ReturnValue".to_owned()]
        )]
    );

    let put = |class, flags| PutClass {
        flags,
        ..PutClass::new(class)
    };
    let copy = renamed(&link, "Test_Copy", None);
    client
        .put_class(&put(copy.clone(), flags::CREATE_ONLY))
        .await
        .expect("create the class");
    let stored = client.get_class("Test_Copy").await.expect("the new class");
    assert_eq!(stored.name(), Some("Test_Copy"));
    assert_eq!(shape(&stored), shape(&link));
    let error = client
        .put_class(&put(copy.clone(), flags::CREATE_ONLY))
        .await
        .expect_err("exists");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_ALREADY_EXISTS));
    let error = client
        .put_class(&put(renamed(&link, "Test_Missing", None), flags::UPDATE_ONLY))
        .await
        .expect_err("missing");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));

    // A subclass with an instance, removed with its superclass.
    client
        .put_class(&put(
            renamed(&link, "Test_Child", Some("Test_Copy")),
            flags::CREATE_OR_UPDATE,
        ))
        .await
        .expect("subclass");
    let mut child = client.get_class("Test_Child").await.expect("subclass").spawn_instance();
    child.set("Id", CimValue::String("c1".into())).unwrap();
    client.put_instance(&PutInstance::new(child)).await.expect("instance");
    assert_eq!(client.instances("Test_Child").await.expect("instances").len(), 1);
    client.delete_class("Test_Copy").await.expect("delete");
    for class in ["Test_Copy", "Test_Child"] {
        let error = client.get_class(class).await.expect_err("deleted");
        assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    }
    assert!(client.instances("Test_Child").await.expect("instances").is_empty());
    let error = client.delete_class("Test_Copy").await.expect_err("deleted");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    assert!(client.get_class("Test_Link").await.is_ok());
}

/// Classes that name each other as their superclass: the server answers, and goes on.
#[tokio::test]
async fn cyclic_classes() {
    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");
    let link = client.get_class("Test_Link").await.expect("class");
    for (name, superclass) in [("Test_A", "Test_B"), ("Test_B", "Test_A"), ("Test_Self", "Test_Self")] {
        let class = PutClass::new(renamed(&link, name, Some(superclass)));
        client.put_class(&class).await.expect("class");
    }
    for name in ["Test_A", "Test_B", "Test_Self"] {
        let class = client.get_class(name).await.expect("class");
        assert_eq!(class.name(), Some(name));
    }
    assert!(client.instances("Test_A").await.expect("instances").is_empty());
    client.delete_class("Test_A").await.expect("delete");
    let error = client
        .get_class("Test_B")
        .await
        .expect_err("deleted with its superclass");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
}

/// Class and instance enumerations over a class hierarchy, deep by default and shallow with
/// `WBEM_FLAG_SHALLOW`; queries select the instances of subclasses.
#[tokio::test]
async fn class_hierarchy() {
    let mut repository = Repository::new();
    for (class, superclass) in [
        ("Test_Base", None),
        ("Test_Mid", Some("Test_Base")),
        ("Test_Leaf", Some("Test_Mid")),
    ] {
        let superclass = superclass.map(|s| format!(r#" SUPERCLASS="{s}""#)).unwrap_or_default();
        repository
            .add_class(
                NAMESPACE,
                &format!(
                    r#"<CLASS NAME="{class}"{superclass}><PROPERTY NAME="Name" TYPE="string"></PROPERTY></CLASS>"#
                ),
            )
            .expect("class");
        repository.add(
            NAMESPACE,
            Instance::new(class, "").with("Name", Value::Text(class.to_lowercase())),
        );
    }
    let server = WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server");
    let client = connect(&server, NAMESPACE).await.expect("login");

    async fn class_names(client: &WmiClient, superclass: &str, shallow: bool) -> ironwmi_tokio::Result<Vec<String>> {
        let mut request = ClassEnum::new(superclass);
        if shallow {
            request.flags |= flags::SHALLOW;
        }
        let mut results = client.class_enum(&request, 10).await?;
        let mut names = Vec::new();
        while let Some(page) = results.next_page().await? {
            names.extend(
                page.objects
                    .iter()
                    .filter_map(|o| o.object.as_class()?.name().map(str::to_owned)),
            );
        }
        names.sort();
        Ok(names)
    }
    assert_eq!(
        class_names(&client, "", false).await.unwrap(),
        ["Test_Base", "Test_Leaf", "Test_Mid"]
    );
    assert_eq!(class_names(&client, "", true).await.unwrap(), ["Test_Base"]);
    assert_eq!(
        class_names(&client, "Test_Base", false).await.unwrap(),
        ["Test_Leaf", "Test_Mid"]
    );
    assert_eq!(class_names(&client, "Test_Base", true).await.unwrap(), ["Test_Mid"]);
    let error = class_names(&client, "Test_None", false).await.expect_err("unknown");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_CLASS));

    let leaf = client.get_class("Test_Leaf").await.expect("class");
    assert_eq!(leaf.current.class.derivation, ["Test_Mid", "Test_Base"]);

    assert_eq!(client.instances("Test_Base").await.expect("deep").len(), 3);
    let shallow = InstanceEnum {
        flags: flags::RETURN_IMMEDIATELY | flags::FORWARD_ONLY | flags::SHALLOW,
        ..InstanceEnum::new("Test_Base")
    };
    let mut results = client.instance_enum(&shallow, 10).await.expect("shallow");
    let mut count = 0;
    while let Some(page) = results.next_page().await.expect("page") {
        count += page.objects.len();
    }
    assert_eq!(count, 1);
    let mid = client.query_instances("SELECT * FROM Test_Mid").await.expect("query");
    let mut names: Vec<_> = mid.iter().map(|i| i.class_name().to_owned()).collect();
    names.sort();
    assert_eq!(names, ["Test_Leaf", "Test_Mid"]);
}

/// A refresher: classes the repository defines are refreshed remotely (one `RemoteRefresh`), the others
/// are read by the client; values and instances added since show up, stopped entries do not.
#[tokio::test]
async fn refresher() {
    const COUNTER_CLASS: &str = r#"<CLASS NAME="Test_Counter">
<PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Value" TYPE="uint64"></PROPERTY>
</CLASS>"#;
    let counter = |name: &str, value: u64| {
        Instance::new("Test_Counter", "")
            .with("Name", Value::Text(name.into()))
            .with("Value", Value::Text(value.to_string()))
    };
    let mut repository = Repository::new();
    repository.add_class(NAMESPACE, COUNTER_CLASS).expect("class");
    repository.add(NAMESPACE, counter("a", 1));
    repository.add(NAMESPACE, counter("b", 2));
    repository.add(
        NAMESPACE,
        Instance::new("Test_Loose", "").with("Name", Value::Text("x".into())),
    );
    let server = WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server");
    let client = connect(&server, NAMESPACE).await.expect("login");

    let mut refresher = client.refresher().await.expect("IWbemRefreshingServices");
    let all = refresher.add_enum("Test_Counter").await.expect("enum");
    let one = refresher.add_object(r#"Test_Counter.Name="a""#).await.expect("object");
    let template = client.get_object(r#"Test_Counter.Name="b""#).await.expect("b");
    let by_template = refresher.add_template(template).await.expect("template");
    let loose = refresher.add_enum("Test_Loose").await.expect("loose");
    assert_eq!(refresher.is_remote(all), Some(true));
    assert_eq!(refresher.is_remote(one), Some(true));
    assert_eq!(refresher.is_remote(by_template), Some(true));
    assert_eq!(refresher.is_remote(loose), Some(false));
    let error = refresher.add_enum("Test_None").await.expect_err("unknown class");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_CLASS));

    let values = |refreshed: &[ironwmi_tokio::connector::Refreshed], id: u32| -> Vec<(String, u64)> {
        let entry = refreshed.iter().find(|r| r.id == id).expect("entry");
        let mut values: Vec<_> = entry
            .instances
            .iter()
            .map(|i| {
                let name = match i.get("Name") {
                    Some(CimValue::String(name)) => name.clone(),
                    other => panic!("Name: {other:?}"),
                };
                let value = match i.get("Value") {
                    Some(CimValue::Uint64(value)) => *value,
                    _ => 0,
                };
                (name, value)
            })
            .collect();
        values.sort();
        values
    };
    let refreshed = refresher.refresh().await.expect("refresh");
    assert_eq!(refreshed.len(), 4);
    assert_eq!(values(&refreshed, all), [("a".into(), 1), ("b".into(), 2)]);
    assert_eq!(values(&refreshed, one), [("a".into(), 1)]);
    assert_eq!(values(&refreshed, by_template), [("b".into(), 2)]);
    assert_eq!(values(&refreshed, loose), [("x".into(), 0)]);

    // Changes since the last refresh.
    let mut a = client.get_instance(r#"Test_Counter.Name="a""#).await.expect("a");
    a.set("Value", CimValue::Uint64(10)).expect("Value");
    client
        .put_instance(&PutInstance {
            flags: flags::UPDATE_ONLY,
            ..PutInstance::new(a)
        })
        .await
        .expect("update");
    server.repository().lock().unwrap().add(NAMESPACE, counter("c", 3));
    let refreshed = refresher.refresh().await.expect("refresh");
    assert_eq!(
        values(&refreshed, all),
        [("a".into(), 10), ("b".into(), 2), ("c".into(), 3)]
    );
    assert_eq!(values(&refreshed, one), [("a".into(), 10)]);

    refresher.remove(all).await.expect("stop");
    refresher.remove(loose).await.expect("forget");
    let refreshed = refresher.refresh().await.expect("refresh");
    let ids: Vec<u32> = refreshed.iter().map(|r| r.id).collect();
    assert_eq!(ids, [one, by_template]);

    // A key value with the characters that a path escapes.
    let odd = r#"C:\a "b""#;
    server.repository().lock().unwrap().add(NAMESPACE, counter(odd, 4));
    let template = client
        .get_object(r#"Test_Counter.Name="C:\\a \"b\"""#)
        .await
        .expect("odd");
    let by_odd_template = refresher.add_template(template).await.expect("template");
    let refreshed = refresher.refresh().await.expect("refresh");
    assert_eq!(values(&refreshed, by_odd_template), [(odd.to_owned(), 4)]);
    refresher.remove(by_odd_template).await.expect("stop");

    // The same remote refresher is found again: nothing to reconnect.
    assert!(refresher.reconnect().await.expect("reconnect").is_empty());
    assert_eq!(refresher.refresh().await.expect("refresh").len(), 2);

    // A refresher holds so many entries.
    let error = loop {
        if let Err(error) = refresher.add_enum("Test_Loose").await {
            break error;
        }
    };
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_QUOTA_VIOLATION));
    refresher.close().await.expect("close");
}

/// Asynchronous calls: the server calls back a sink the client hosts with the results and the final status.
#[cfg(feature = "async-calls")]
#[tokio::test]
async fn asynchronous_calls() {
    use ironwmi_tokio::SinkEvent;
    use ironwmi_tokio::pdu::AsyncCall;

    let server = server().await;
    let mut client = connect(&server, NAMESPACE).await.expect("login");
    client.set_callback_address(std::net::Ipv4Addr::LOCALHOST.into());

    let (objects, status) = client
        .exec_query_async("SELECT * FROM Win32_Process")
        .await
        .expect("ExecQueryAsync")
        .finish()
        .await
        .expect("results");
    assert_eq!(objects.len(), 25, "delivered in batches");
    assert_eq!(status.status, WbemStatus::WBEM_S_NO_ERROR);
    assert!(client.callback_address().is_some());

    // NextAsync pages an enumeration to a sink: WBEM_S_FALSE once it ends first.
    let mut results = client
        .exec_query(&Query::new("SELECT * FROM Win32_Process"), 10)
        .await
        .expect("ExecQuery");
    let (page, status) = results.next_async(&client, 10).await.unwrap().finish().await.unwrap();
    assert_eq!((page.len(), status.status), (10, WbemStatus::WBEM_S_NO_ERROR));
    let (page, status) = results.next_async(&client, 20).await.unwrap().finish().await.unwrap();
    assert_eq!((page.len(), status.status), (15, WbemStatus::WBEM_S_FALSE));
    let (page, status) = results.next_async(&client, 0).await.unwrap().finish().await.unwrap();
    assert_eq!((page.len(), status.status), (0, WbemStatus::WBEM_S_FALSE));
    results.close().await.expect("close");

    // A failure comes as the final status, not as the call's result.
    let error = client
        .call_async(
            AsyncCall::GetObject {
                path: "Win32_Process.Handle=\"9\"",
            },
            0,
        )
        .await
        .expect("GetObjectAsync starts")
        .finish()
        .await
        .expect_err("no such instance");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));

    let (objects, _) = client
        .call_async(AsyncCall::GetObject { path: "Win32_Process" }, 0)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert!(objects[0].object.as_class().is_some());
    let (objects, _) = client
        .call_async(AsyncCall::CreateInstanceEnum { class: "Win32_Process" }, 0)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert_eq!(objects.len(), 25);
    let (output, _) = client
        .call_async(
            AsyncCall::ExecMethod {
                path: "Win32_Process.Handle=\"1003\"",
                method: "GetOwner",
                input: None,
            },
            0,
        )
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    let output = output[0].object.as_instance().expect("output parameters");
    assert_eq!(output.get("User"), Some(&CimValue::String("owner-of-p3.exe".into())));
    let (objects, _) = client
        .call_async(
            AsyncCall::DeleteInstance {
                path: "Win32_Process.Handle=\"1000\"",
            },
            0,
        )
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert!(objects.is_empty());
    assert_eq!(client.instances("Win32_Process").await.unwrap().len(), 24);

    // PutInstanceAsync: the path of the instance comes with the final status (strParam).
    let mut instance = client.get_class("Win32_Process").await.unwrap().spawn_instance();
    instance.set("Handle", CimValue::String("3000".into())).unwrap();
    let unit = ironwmi_tokio::wmio::EncodingUnit::new(ObjectBlock::instance(instance));
    let (objects, status) = client
        .call_async(AsyncCall::PutInstance { instance: &unit }, 0)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    assert!(objects.is_empty());
    assert_eq!(status.param.as_deref(), Some("Win32_Process.Handle=\"3000\""));
    client.delete_instance("Win32_Process.Handle=\"3000\"").await.unwrap();

    // Events come until the call is cancelled.
    let mut events = client
        .call_async(
            AsyncCall::ExecNotificationQuery {
                query: "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
            },
            0,
        )
        .await
        .expect("ExecNotificationQueryAsync");
    server.repository().lock().unwrap().raise_event(
        NAMESPACE,
        Instance::new("__InstanceCreationEvent", "")
            .with("TargetInstance", Value::Instance(process("started.exe", 5000))),
    );
    let Some(SinkEvent::Objects(delivered)) = events.next().await else {
        panic!("no event");
    };
    assert_eq!(delivered.len(), 1);
    events.cancel().await.expect("CancelAsyncCall");
    let Some(SinkEvent::Done(status)) = events.next().await else {
        panic!("no final status");
    };
    assert_eq!(status.status, WbemStatus::WBEM_E_CALL_CANCELLED);
    assert!(events.next().await.is_none());
    // A sink that is not in use: nothing to cancel.
    assert!(events.cancel().await.is_err());

    // NextAsync on an event subscription waits for the events.
    let mut subscription = client
        .exec_notification_query(&NotificationQuery::new(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'",
        ))
        .await
        .expect("subscribe");
    let mut page = subscription.next_async(&client, 2).await.expect("NextAsync");
    for id in [6000, 6001] {
        server.repository().lock().unwrap().raise_event(
            NAMESPACE,
            Instance::new("__InstanceCreationEvent", "").with("TargetInstance", Value::Instance(process("e.exe", id))),
        );
    }
    let mut delivered = 0;
    while let Some(event) = page.next().await {
        match event {
            SinkEvent::Objects(objects) => delivered += objects.len(),
            SinkEvent::Done(status) => assert_eq!(status.status, WbemStatus::WBEM_S_NO_ERROR),
            SinkEvent::Progress(_) => {}
        }
    }
    assert_eq!(delivered, 2);
    subscription.close().await.expect("close");

    client.close().await.expect("close");
}

/// `SetClientInfo` at the login, and `IWbemBackupRestore(Ex)`: a restore brings the backed-up repository back
/// and ends the connections of earlier logins.
#[tokio::test]
async fn client_info_backup_and_restore() {
    use ironwmi_tokio::WmiBackupRestore;

    let server = server().await;
    let dcom = || {
        DcomClient::new("127.0.0.1", credentials("s3cret!"))
            .with_spn("host/testserver")
            .with_connector(server.connector())
    };
    let client = WmiClient::connect_with(dcom(), Login::new(NAMESPACE).with_client_info("WORKSTATION", 4242))
        .await
        .expect("login");
    assert_eq!(server.client_infos(), [("WORKSTATION".to_owned(), 4242)]);

    let admin = WmiBackupRestore::connect_with(dcom()).await.expect("WbemBackupRestore");
    assert!(admin.is_extended());
    admin.backup("C:\\Windows\\Temp\\wmi.rec").await.expect("backup");
    assert_eq!(server.backups(), ["c:\\windows\\temp\\wmi.rec"]);
    client
        .delete_instance("Win32_Process.Handle=\"1000\"")
        .await
        .expect("delete");
    assert_eq!(client.instances("Win32_Process").await.unwrap().len(), 24);

    let missing = admin.restore("C:\\nothing.rec").await.expect_err("no such backup");
    assert_eq!(missing.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    admin.restore("C:\\Windows\\Temp\\wmi.rec").await.expect("restore");
    // The connection of the earlier login is gone.
    assert!(client.instances("Win32_Process").await.is_err());
    let client = connect(&server, NAMESPACE).await.expect("login again");
    assert_eq!(client.instances("Win32_Process").await.unwrap().len(), 25);

    admin.pause().await.expect("pause");
    assert!(server.is_paused());
    let twice = admin.pause().await.expect_err("already paused");
    assert_eq!(twice.status(), Some(WbemStatus::WBEM_E_INVALID_OPERATION));
    admin.resume().await.expect("resume");
    assert!(!server.is_paused());
    let twice = admin.resume().await.expect_err("not paused");
    assert_eq!(twice.status(), Some(WbemStatus::WBEM_E_INVALID_OPERATION));

    admin.close().await.expect("close");
    client.close().await.expect("close");
}

/// `QueryObjectSink`: the objects a client indicates to the server's sink become events of the namespace.
#[tokio::test]
async fn query_object_sink() {
    let server = server().await;
    server
        .repository()
        .lock()
        .unwrap()
        .add_class(
            NAMESPACE,
            r#"<CLASS NAME="Test_Event" SUPERCLASS="__ExtrinsicEvent"><PROPERTY NAME="Message" TYPE="string"></PROPERTY></CLASS>"#,
        )
        .expect("event class");
    let client = connect(&server, NAMESPACE).await.expect("login");
    let mut subscription = client
        .exec_notification_query(&NotificationQuery::new("SELECT * FROM Test_Event"))
        .await
        .expect("subscribe");

    let sink = client.query_object_sink().await.expect("QueryObjectSink");
    let mut event = client.get_class("Test_Event").await.expect("class").spawn_instance();
    event
        .set("Message", CimValue::String("from the client".into()))
        .expect("Message");
    sink.indicate(vec![ironwmi_tokio::wmio::EncodingUnit::new(ObjectBlock::instance(
        event,
    ))])
    .await
    .expect("Indicate");
    sink.set_status(WbemStatus::WBEM_S_NO_ERROR).await.expect("SetStatus");
    sink.release().await.expect("release");

    let events = subscription.next_events(10, 100).await.expect("events");
    assert_eq!(events.len(), 1);
    let event = events[0].object.as_instance().expect("an instance");
    assert_eq!(event.class_name(), "Test_Event");
    assert_eq!(event.get("Message"), Some(&CimValue::String("from the client".into())));
    subscription.close().await.expect("close");
    client.close().await.expect("close");
}

/// The `IWbemLevel1Login` methods that do nothing ([MS-WMI] 3.1.4.1.1-3): `EstablishPosition` answers
/// `LocaleVersion` 1, `RequestChallenge` and `WBEMLogin` `WBEM_E_NOT_SUPPORTED`.
#[tokio::test]
async fn level1_login_reserved_methods() {
    use ironmsrpc_tokio::dcom::orpc_this;
    use ironmsrpc_tokio::dcom_pdu::{OrpcResponse, orpc_request};
    use ironmsrpc_tokio::ndr::WideString;
    use ironwmi_tokio::pdu::{CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN};

    let server = server().await;
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!"))
        .with_spn("host/testserver")
        .with_connector(server.connector());
    let login = dcom
        .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
        .await
        .expect("activate");

    let stub = orpc_request(&orpc_this(), |e| {
        e.write_value(&None::<WideString>)?;
        e.write_u32(0);
        Ok(())
    })
    .unwrap();
    let response = login.call(3, &stub).await.expect("EstablishPosition");
    let mut response = OrpcResponse::decode(&response).unwrap();
    assert_eq!(response.decoder.read_u32().unwrap(), 1, "LocaleVersion");
    assert_eq!(response.decoder.read_u32().unwrap(), 0);

    let stub = orpc_request(&orpc_this(), |e| {
        e.write_value(&None::<WideString>)?;
        e.write_value(&None::<WideString>)
    })
    .unwrap();
    let response = login.call(4, &stub).await.expect("RequestChallenge");
    let tail = &response[response.len() - 4..];
    assert_eq!(
        u32::from_le_bytes(tail.try_into().unwrap()),
        WbemStatus::WBEM_E_NOT_SUPPORTED.0
    );

    let stub = orpc_request(&orpc_this(), |e| {
        e.write_value(&None::<WideString>)?;
        // reserved2: a unique pointer, NULL.
        e.write_u32(0);
        e.write_i32(0);
        // reserved4: IWbemContext, NULL.
        e.write_u32(0);
        Ok(())
    })
    .unwrap();
    let response = login.call(5, &stub).await.expect("WBEMLogin");
    let tail = &response[response.len() - 4..];
    assert_eq!(
        u32::from_le_bytes(tail.try_into().unwrap()),
        WbemStatus::WBEM_E_NOT_SUPPORTED.0
    );
    login.release().await.expect("release");
}

/// `ClassSchema::from_class` of a class read over DCOM equals the CIM-XML definition the server was given:
/// keys, a typed reference, an embedded instance, an array, and in, out and in-out parameters.
#[tokio::test]
async fn class_schema_from_dcom() {
    use ironwmi_server::wsman::ClassSchema;

    let server = server().await;
    let client = connect(&server, NAMESPACE).await.expect("login");
    for (name, xml) in [("Test_Link", LINK_CLASS), ("Win32_Process", PROCESS_CLASS)] {
        let over_dcom = ClassSchema::from_class(&client.get_class(name).await.expect("class"));
        let mut declared = ClassSchema::from_element(&ironwmi_server::wsman::xml::parse(xml).unwrap()).unwrap();
        declared.properties.sort_by_key(|p| p.name.to_ascii_lowercase());
        assert_eq!(over_dcom, declared, "{name}");
    }
    client.close().await.expect("close");
}

/// The client's `IWbemContext` reaches the method handlers that read it, as text; none once it is cleared.
#[tokio::test]
async fn context_reaches_methods() {
    use ironwmi_tokio::{ContextValue, WbemContext};

    let server = server().await;
    server.repository().lock().unwrap().on_method_with_context(
        NAMESPACE,
        "Win32_Process",
        "Create",
        Box::new(|_, _, context| {
            let value = |name: &str| context.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
            assert_eq!(value("__RequiredArchitecture").as_deref().unwrap_or("true"), "true");
            assert_eq!(value("Tags").as_deref().unwrap_or("a,b"), "a,b");
            Ok(vec![
                ("ReturnValue".into(), Value::Text(context.len().to_string())),
                (
                    "ProcessId".into(),
                    Value::Text(value("__ProviderArchitecture").unwrap_or_else(|| "0".into())),
                ),
            ])
        }),
    );
    let mut client = connect(&server, NAMESPACE).await.expect("login");
    let create = async |client: &WmiClient| {
        let output = client
            .call_method(
                "Win32_Process",
                "Create",
                [("CommandLine", CimValue::String("x".into()))],
            )
            .await
            .expect("Create")
            .expect("output");
        (output.get("ReturnValue").cloned(), output.get("ProcessId").cloned())
    };
    client.set_context(Some(
        WbemContext::new(ironwmi_tokio::pdu::Uuid::new(1, 2, 3, [4; 8]))
            .with("__ProviderArchitecture", ContextValue::I4(32))
            .with("__RequiredArchitecture", ContextValue::Bool(true))
            .with(
                "Tags",
                ContextValue::Array(vec![ContextValue::Bstr("a".into()), ContextValue::Bstr("b".into())]),
            ),
    ));
    assert_eq!(
        create(&client).await,
        (Some(CimValue::Uint32(3)), Some(CimValue::Uint32(32)))
    );
    client.set_context(None);
    let context = ironwmi_tokio::new_context().with("Tags", vec!["a", "b"].into());
    let output = create(&client.with_context(Some(context))).await;
    assert_eq!(output, (Some(CimValue::Uint32(1)), Some(CimValue::Uint32(0))));
    // Only that call had a context.
    assert_eq!(
        create(&client).await,
        (Some(CimValue::Uint32(0)), Some(CimValue::Uint32(0)))
    );
    client.close().await.expect("close");
}

/// Event subscriptions run until cancelled, each in a task of its own: a client used to be able to start any
/// number. The server runs at most 256 asynchronous operations at once.
#[cfg(feature = "async-calls")]
#[tokio::test(flavor = "multi_thread")]
async fn asynchronous_operations_are_bounded() {
    use ironwmi_tokio::pdu::AsyncCall;

    let server = server().await;
    let mut client = connect(&server, NAMESPACE).await.expect("login");
    client.set_callback_address(std::net::Ipv4Addr::LOCALHOST.into());
    let query = AsyncCall::ExecNotificationQuery {
        query: "SELECT * FROM __InstanceCreationEvent WITHIN 1",
    };
    let mut running = Vec::new();
    for _ in 0..256 {
        running.push(client.call_async(query, 0).await.expect("within the bound"));
    }
    assert!(client.call_async(query, 0).await.is_err(), "the 257th");
    let mut first = running.swap_remove(0);
    first.cancel().await.expect("CancelAsyncCall");
    while first.next().await.is_some() {}
    client.call_async(query, 0).await.expect("one ended: room for another");
}

/// Each backup is a copy of the repository in memory: a client used to be able to make any number of them.
#[tokio::test]
async fn backups_are_bounded() {
    use ironwmi_tokio::WmiBackupRestore;

    let server = server().await;
    let admin = WmiBackupRestore::connect_with(
        DcomClient::new("127.0.0.1", credentials("s3cret!"))
            .with_spn("host/testserver")
            .with_connector(server.connector()),
    )
    .await
    .expect("WbemBackupRestore");
    for i in 0..64 {
        admin
            .backup(&format!("C:\\Temp\\{i}.rec"))
            .await
            .expect("within the bound");
    }
    assert!(admin.backup("C:\\Temp\\more.rec").await.is_err());
    admin
        .backup("C:\\Temp\\0.rec")
        .await
        .expect("a file kept is written again");
    assert_eq!(server.backups().len(), 64);
}

/// Connects to a server that stops answering, for the client, after some more answers.
struct Silenced {
    server: Arc<dyn Connector>,
    answers: Arc<AtomicUsize>,
}

impl Connector for Silenced {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> Connecting<'a> {
        Box::pin(async move {
            let (mut from_server, mut to_server) = tokio::io::split(self.server.connect(host, port).await?);
            let (near, far) = tokio::io::duplex(1 << 16);
            let (mut from_client, mut to_client) = tokio::io::split(far);
            let answers = Arc::clone(&self.answers);
            tokio::spawn(async move {
                // Fails when the client is gone.
                let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
            });
            tokio::spawn(async move {
                let mut pdu = vec![0; 16];
                while from_server.read_exact(&mut pdu[..16]).await.is_ok() {
                    pdu.resize(usize::from(u16::from_le_bytes([pdu[8], pdu[9]])), 0);
                    let is_last = pdu[3] & 2 != 0;
                    if from_server.read_exact(&mut pdu[16..]).await.is_err() {
                        break;
                    }
                    let left = answers.load(Ordering::SeqCst);
                    if left > 0 && to_client.write_all(&pdu).await.is_err() {
                        break;
                    }
                    if is_last && left > 0 && left != usize::MAX {
                        answers.store(left - 1, Ordering::SeqCst);
                    }
                }
            });
            Ok(Box::new(near) as Box<dyn ByteStream>)
        })
    }
}

/// To create an object has the time of any other call.
#[tokio::test]
async fn creating_an_object_does_not_wait_for_ever() {
    let server = server().await;
    let answers = Arc::new(AtomicUsize::new(usize::MAX));
    let connector = Silenced {
        server: server.connector(),
        answers: Arc::clone(&answers),
    };
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!"))
        .with_spn("host/testserver")
        .with_connector(Arc::new(connector));
    let timeouts = Timeouts::new(Some(Duration::from_secs(30)), Some(Duration::from_secs(2)));
    let client = WmiClient::connect_with_timeouts(dcom, Login::new(NAMESPACE), timeouts)
        .await
        .expect("login");
    let handle = |id: &str| [("Handle", CimValue::String(id.into()))];
    let path = client.create_row("Win32_Process", &handle("70")).await.expect("create");
    assert_eq!(path, r#"root\cimv2:Win32_Process.Handle="70""#);

    // The class and the call are answered, and its result is not.
    answers.store(2, Ordering::SeqCst);
    let properties = handle("71");
    let create = client.create_row("Win32_Process", &properties);
    let result = tokio::time::timeout(Duration::from_secs(60), create).await;
    assert!(matches!(result, Ok(Err(Error::Timeout(_)))), "{result:?}");
    assert_eq!(answers.load(Ordering::SeqCst), 0);
}

/// The domain of an account may be left out, but it is not another one, with and without SPNEGO.
#[tokio::test(flavor = "multi_thread")]
async fn accounts_with_and_without_a_domain() {
    let server = WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository())
        .await
        .expect("server");
    for package in [AuthPackage::Negotiate, AuthPackage::Ntlm] {
        for (user, may) in [
            ("alice", true),
            ("TEST\\alice", true),
            ("OTHER\\alice", false),
            ("nobody", false),
            ("TEST\\nobody", false),
        ] {
            let credentials = Credentials::new(user, "s3cret!").with_package(package);
            let dcom = DcomClient::new("127.0.0.1", credentials).with_connector(server.connector());
            let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE)).await;
            assert_eq!(client.is_ok(), may, "{user} with {package:?}: {:?}", client.err());
        }
    }
}
