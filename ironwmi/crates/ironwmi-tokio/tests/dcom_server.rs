//! WmiClient (WMI over DCOM) against ironwmi-server's DCOM side on a local port: login, queries, objects,
//! classes, methods, instances, namespaces, semisynchronous calls and events, with no Windows machine.

use ironwmi_tokio::connector::Poll;

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WmiDcomServer};
use ironwmi_tokio::connector::{Login, NotificationQuery, PutInstance};
use ironwmi_tokio::pdu::{WbemStatus, flags};
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{AuthPackage, Credentials, DcomClient, WmiClient};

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
        .with_resolver_port(server.address().port());
    WmiClient::connect_with(dcom, Login::new(namespace)).await
}

async fn server() -> WmiDcomServer {
    WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository())
        .await
        .expect("server")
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

    // Login to a namespace the repository does not have.
    let error = connect(&server, "root\\nowhere").await.expect_err("missing namespace");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_NAMESPACE));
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
        .with_resolver_port(server.address().port());
    WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect_err("refused");
}
