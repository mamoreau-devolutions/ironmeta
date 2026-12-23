//! Restart, shutdown and the registry, against ironwmi-server's DCOM side and Windows.

use std::sync::{Arc, Mutex};

use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WmiDcomServer};
use ironwmi_tokio::connector::Login;
use ironwmi_tokio::{AuthPackage, Credentials, DcomClient, Error, Hive, RegistryValue, Shutdown, WmiClient};

const NAMESPACE: &str = "root\\cimv2";

fn parameter(name: &str, ty: &str, is_output: bool, is_array: bool) -> String {
    let direction = if is_output { "Out" } else { "In" };
    let element = if is_array { "PARAMETER.ARRAY" } else { "PARAMETER" };
    format!(
        r#"<{element} NAME="{name}" TYPE="{ty}"><QUALIFIER NAME="{direction}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></{element}>"#
    )
}

fn registry_class() -> String {
    let key = [
        parameter("hDefKey", "uint32", false, false),
        parameter("sSubKeyName", "string", false, false),
    ]
    .concat();
    let name = parameter("sValueName", "string", false, false);
    let names = parameter("sNames", "string", true, true);
    let method = |method: &str, parameters: &str| {
        format!(
            r#"<METHOD NAME="{method}" TYPE="uint32"><QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>{key}{parameters}</METHOD>"#
        )
    };
    let get = |suffix: &str, output: String| method(&format!("Get{suffix}Value"), &format!("{name}{output}"));
    [
        r#"<CLASS NAME="StdRegProv">"#.to_owned(),
        method("EnumKey", &names),
        method(
            "EnumValues",
            &format!("{names}{}", parameter("Types", "sint32", true, true)),
        ),
        get("String", parameter("sValue", "string", true, false)),
        get("ExpandedString", parameter("sValue", "string", true, false)),
        get("Binary", parameter("uValue", "uint8", true, true)),
        get("DWORD", parameter("uValue", "uint32", true, false)),
        get("MultiString", parameter("sValue", "string", true, true)),
        get("QWORD", parameter("uValue", "uint64", true, false)),
        "</CLASS>".to_owned(),
    ]
    .concat()
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

fn list(values: &[&str]) -> Value {
    Value::Array(values.iter().map(|v| text(v)).collect())
}

async fn server(flags: Arc<Mutex<Vec<String>>>) -> WmiDcomServer {
    let mut repository = Repository::new();
    let shutdown = [
        parameter("Flags", "sint32", false, false),
        parameter("Reserved", "sint32", false, false),
    ]
    .concat();
    let system = format!(
        r#"<CLASS NAME="Win32_OperatingSystem"><PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY><METHOD NAME="Win32Shutdown" TYPE="uint32">{shutdown}</METHOD></CLASS>"#
    );
    repository.add_class(NAMESPACE, &system).expect("class");
    repository.add_class(NAMESPACE, &registry_class()).expect("class");
    repository.add(
        NAMESPACE,
        Instance::new("Win32_OperatingSystem", "").with("Name", text("Windows|C:\\Windows")),
    );
    repository.on_method(
        NAMESPACE,
        "Win32_OperatingSystem",
        "Win32Shutdown",
        Box::new(move |target, input| {
            assert!(target.is_some());
            let value = input.text("Flags").unwrap_or_default().to_owned();
            // ERROR_PRIVILEGE_NOT_HELD.
            let result = if value == "0" { "1314" } else { "0" };
            flags.lock().expect("lock").push(value);
            Ok(vec![("ReturnValue".into(), text(result))])
        }),
    );
    let methods: [(&str, &str, Value); 6] = [
        ("GetStringValue", "sValue", text("text")),
        ("GetExpandedStringValue", "sValue", text("C:\\Windows")),
        ("GetBinaryValue", "uValue", list(&["1", "255"])),
        ("GetDWORDValue", "uValue", text("4294967295")),
        ("GetMultiStringValue", "sValue", list(&["a", "", "b"])),
        ("GetQWORDValue", "uValue", text("18446744073709551615")),
    ];
    for (method, name, value) in methods {
        repository.on_method(
            NAMESPACE,
            "StdRegProv",
            method,
            Box::new(move |_, input| {
                Ok(if input.text("sValueName") == Some("gone") {
                    vec![("ReturnValue".into(), text("2"))]
                } else {
                    vec![("ReturnValue".into(), text("0")), (name.into(), value.clone())]
                })
            }),
        );
    }
    repository.on_method(
        NAMESPACE,
        "StdRegProv",
        "EnumKey",
        Box::new(|_, input| {
            assert_eq!(input.text("hDefKey"), Some("2147483650"));
            Ok(match input.text("sSubKeyName") {
                Some("Software") => vec![
                    ("ReturnValue".into(), text("0")),
                    ("sNames".into(), list(&["Microsoft", "read"])),
                ],
                Some("Empty") => vec![("ReturnValue".into(), text("0"))],
                _ => vec![("ReturnValue".into(), text("2"))],
            })
        }),
    );
    repository.on_method(
        NAMESPACE,
        "StdRegProv",
        "EnumValues",
        Box::new(|_, _| {
            Ok(vec![
                ("ReturnValue".into(), text("0")),
                ("sNames".into(), list(&["", "e", "b", "d", "gone", "m", "q", "none"])),
                ("Types".into(), list(&["1", "2", "3", "4", "1", "7", "11", "0"])),
            ])
        }),
    );
    WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server")
}

async fn connect(server: &WmiDcomServer) -> WmiClient {
    let credentials = Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm);
    let dcom = DcomClient::new("127.0.0.1", credentials).with_connector(server.connector());
    WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("connect")
}

#[tokio::test]
async fn shuts_down() {
    let flags = Arc::new(Mutex::new(Vec::new()));
    let server = server(Arc::clone(&flags)).await;
    let client = connect(&server).await;
    client.shut_down(Shutdown::Restart, false).await.expect("restart");
    client.shut_down(Shutdown::Restart, true).await.expect("forced restart");
    client.shut_down(Shutdown::ShutDown, false).await.expect("shut down");
    client.shut_down(Shutdown::PowerOff, true).await.expect("power off");
    let error = client.shut_down(Shutdown::LogOff, false).await.expect_err("refused");
    assert_eq!(error.hresult(), 0x8007_0522, "{error}");
    assert_eq!(*flags.lock().expect("lock"), ["2", "6", "1", "12", "0"]);
}

#[tokio::test]
async fn reads_the_registry() {
    let server = server(Arc::default()).await;
    let client = connect(&server).await;
    let registry = client.registry();
    let hive = Hive::LocalMachine;
    assert_eq!(
        registry.keys(hive, "Software").await.expect("keys"),
        ["Microsoft", "read"]
    );
    assert!(registry.keys(hive, "Empty").await.expect("keys").is_empty());
    let error = registry.keys(hive, "Nowhere").await.expect_err("missing");
    assert!(matches!(error, Error::Method { code: 2, .. }), "{error}");
    let values = registry.values(hive, "Software").await.expect("values");
    let expected = [
        ("", RegistryValue::Text("text".into())),
        ("e", RegistryValue::ExpandedText("C:\\Windows".into())),
        ("b", RegistryValue::Binary(vec![1, 255])),
        ("d", RegistryValue::Dword(u32::MAX)),
        (
            "m",
            RegistryValue::MultiText(vec!["a".into(), String::new(), "b".into()]),
        ),
        ("q", RegistryValue::Qword(u64::MAX)),
        ("none", RegistryValue::Other(0)),
    ];
    assert_eq!(values, expected.map(|(name, value)| (name.to_owned(), value)));
}

/// Reads only: a test does not restart a server that others use.
#[tokio::test(flavor = "multi_thread")]
async fn windows_registry() {
    let variable = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(server), Some(user), Some(password)) = (
        variable("IRONWMI_TEST_SERVER"),
        variable("IRONWMI_TEST_USER"),
        variable("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let client = WmiClient::connect(&server, Credentials::new(user, password), NAMESPACE)
        .await
        .expect("connect");
    let registry = client.registry();
    let hive = Hive::LocalMachine;
    let keys = registry.keys(hive, "SOFTWARE\\Microsoft").await.expect("keys");
    assert!(keys.iter().any(|k| k == "Windows NT"), "{keys:?}");
    let version = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    let values = registry.values(hive, version).await.expect("values");
    let get = |name: &str| values.iter().find(|(n, _)| n == name).map(|(_, v)| v);
    assert!(matches!(get("ProductName"), Some(RegistryValue::Text(name)) if name.starts_with("Windows")));
    assert!(matches!(
        get("CurrentMajorVersionNumber"),
        Some(RegistryValue::Dword(10))
    ));
    assert!(matches!(get("DigitalProductId"), Some(RegistryValue::Binary(id)) if id.len() > 100));
    assert!(matches!(get("InstallTime"), Some(RegistryValue::Qword(time)) if *time > 0));
    let environment = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
    let temp = registry.value(hive, environment, "TEMP", 2).await.expect("TEMP");
    assert!(
        matches!(&temp, RegistryValue::ExpandedText(t) if t.contains(":\\")),
        "{temp:?}"
    );
    let multi = registry
        .value(hive, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "Security Packages", 7)
        .await;
    assert!(matches!(multi, Ok(RegistryValue::MultiText(_))), "{multi:?}");

    // The two views of a 64-bit server.
    let directory = async |bits| {
        let registry = client.registry_view(bits);
        let value = registry.value(
            hive,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
            "ProgramFilesDir",
            1,
        );
        value.await.expect("ProgramFilesDir")
    };
    assert_ne!(directory(64).await, directory(32).await);
    let error = registry.keys(hive, "IronWmi\\Nowhere").await.expect_err("missing");
    assert_eq!(error.hresult(), 0x8007_0002, "{error}");
    client.close().await.expect("close");
}
