//! `WmiQueryClient`: the same rows over WinRM and DCOM, from ironwmi-server and from Windows.

use ironwmi_server::wsman::{Instance, Reference, Value};
use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{
    AuthPackage, Credentials, DcomClient, Error, Row, Timeouts, WinRmConnector, WmiQueryClient, WmiTransport,
};

const NAMESPACE: &str = "root\\cimv2";

const PROCESS_CLASS: &str = r#"<CLASS NAME="Win32_Process">
<PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY NAME="Name" TYPE="string"></PROPERTY>
<PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
<PROPERTY NAME="CreationDate" TYPE="datetime"></PROPERTY>
</CLASS>"#;

const LINK_CLASS: &str = r#"<CLASS NAME="Test_Link">
<PROPERTY NAME="Id" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
<PROPERTY.REFERENCE NAME="Target" REFERENCECLASS="Win32_Process"></PROPERTY.REFERENCE>
<PROPERTY NAME="Snapshot" TYPE="string"><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Win32_Process</VALUE></QUALIFIER></PROPERTY>
<PROPERTY.ARRAY NAME="Tags" TYPE="string"></PROPERTY.ARRAY>
</CLASS>"#;

fn process(name: &str, id: u32) -> Instance {
    Instance::new("Win32_Process", "")
        .with("Handle", Value::Text(id.to_string()))
        .with("Name", Value::Text(name.into()))
        .with("ProcessId", Value::Text(id.to_string()))
        .with("CreationDate", Value::DateTime("2026-12-20T08:45:29.5-05:00".into()))
}

fn repository() -> Repository {
    let mut repository = Repository::new();
    for i in 0..150 {
        repository.add(NAMESPACE, process(&format!("p{i}.exe"), 1000 + i));
    }
    for class in [PROCESS_CLASS, LINK_CLASS] {
        repository.add_class(NAMESPACE, class).expect("class definition");
    }
    let target = Reference::new(NAMESPACE, "Win32_Process", &[("Handle", "1001")]);
    repository.add(
        NAMESPACE,
        Instance::new("Test_Link", "")
            .with("Id", Value::Text("full".into()))
            .with("Target", Value::Reference(target))
            .with("Snapshot", Value::Instance(process("then.exe", 7)))
            .with("Tags", Value::Text("alone".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Test_Link", "").with("Id", Value::Text("empty".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Test_Link", "")
            .with("Id", Value::Text("holes".into()))
            .with(
                "Tags",
                Value::Array(vec![Value::Null, Value::Text("key".into()), Value::Null]),
            ),
    );
    repository
        .add_class(
            "root\\other",
            r#"<CLASS NAME="Other"><PROPERTY NAME="Name" TYPE="string"></PROPERTY></CLASS>"#,
        )
        .expect("class definition");
    repository.add(
        "root\\other",
        Instance::new("Other", "").with("Name", Value::Text("x".into())),
    );
    repository
}

fn credentials(password: &str) -> Credentials {
    Credentials::new("alice", password).with_package(AuthPackage::Ntlm)
}

/// A port where nothing listens.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address").port()
}

#[tokio::test(flavor = "multi_thread")]
async fn both_transports_give_the_same_rows() {
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
    let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
    let connect = |port: u16| {
        let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials("s3cret!"));
        let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
        async move { WmiQueryClient::connect(winrm, dcom, NAMESPACE).await.expect("connect") }
    };
    let mut first = connect(winrm.address().port()).await;
    let mut second = connect(closed_port()).await;
    assert_eq!(
        (first.transport(), second.transport()),
        (WmiTransport::WinRm, WmiTransport::Dcom)
    );
    for query in [
        "SELECT * FROM Win32_Process",
        "SELECT Name, ProcessId FROM Win32_Process WHERE Handle = '1003'",
        "SELECT * FROM Test_Link",
        "SELECT Tags,Snapshot FROM Test_Link",
        "REFERENCES OF {Win32_Process.Handle='1001'}",
    ] {
        let rows = first.query(query).await.expect(query);
        assert!(!rows.is_empty(), "{query}");
        assert_eq!(rows, second.query(query).await.expect(query), "{query}");
    }

    let links = first.query("SELECT * FROM Test_Link").await.expect("links");
    let text = |row: &Row, name: &str| row.get(name).and_then(CimValue::as_str).map(str::to_owned);
    assert_eq!(
        text(&links[0], "Target").as_deref(),
        Some(r#"Win32_Process.Handle="1001""#)
    );
    let snapshot = links[0].object("Snapshot").expect("an embedded object");
    assert_eq!(text(snapshot, "Name").as_deref(), Some("then.exe"));
    let date = snapshot.get("CreationDate").and_then(CimValue::as_date_time);
    assert_eq!(date.and_then(|d| d.timestamp()).map(|t| t.offset_minutes()), Some(-300));
    assert!(links[1].properties().any(|p| p == ("Tags", None)));
    let tags = CimValue::Array(vec![CimValue::Null, CimValue::String("key".into()), CimValue::Null]);
    assert_eq!(links[2].get("Tags"), Some(&tags));

    for client in [&mut first, &mut second] {
        let rows = client
            .query_in("root/other", "SELECT * FROM Other")
            .await
            .expect("other namespace");
        assert_eq!((rows.len(), rows[0].class_name()), (1, "Other"));
        assert_eq!(client.query("SELECT * FROM Test_Link").await.expect("back").len(), 3);
    }
    first.close().await.expect("close");
    second.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_password_is_not_tried_again() {
    let config = || ServerConfig::with_user("alice", "s3cret!");
    let winrm = WinRmServer::start(config(), repository()).await.expect("WinRM server");
    let dcom = WmiDcomServer::start(config(), repository()).await.expect("DCOM server");
    let winrm = WinRmConnector::http(&winrm.address().to_string(), credentials("wrong"));
    let dcom = DcomClient::new("127.0.0.1", credentials("s3cret!")).with_connector(dcom.connector());
    let error = WmiQueryClient::connect(winrm.clone(), dcom.clone(), NAMESPACE)
        .await
        .expect_err("a wrong password");
    assert_eq!(error.hresult(), 0x8007_0005, "{error}");
    let client = WmiQueryClient::connect_if(winrm, dcom, NAMESPACE, Timeouts::default(), |_| true)
        .await
        .expect("connect over DCOM");
    assert_eq!(client.transport(), WmiTransport::Dcom);
}

#[test]
fn unavailable() {
    let io = |kind: std::io::ErrorKind| Error::Io(kind.into());
    assert!(WmiQueryClient::is_unavailable(&io(
        std::io::ErrorKind::ConnectionRefused
    )));
    assert!(WmiQueryClient::is_unavailable(&io(std::io::ErrorKind::ConnectionReset)));
    assert!(WmiQueryClient::is_unavailable(&Error::Timeout("late".into())));
}

/// Against Windows: what each transport leaves out or writes its own way.
#[tokio::test(flavor = "multi_thread")]
async fn windows_gives_the_same_rows() {
    let variable = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(server), Some(user), Some(password)) = (
        variable("IRONWMI_TEST_SERVER"),
        variable("IRONWMI_TEST_USER"),
        variable("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let credentials = || Credentials::new(user.as_str(), password.as_str()).with_package(AuthPackage::Ntlm);
    let connect = |host: String| {
        let winrm = WinRmConnector::http(&host, credentials());
        let dcom = DcomClient::new(&server, credentials());
        async move { WmiQueryClient::connect(winrm, dcom, NAMESPACE).await.expect("connect") }
    };
    let mut first = connect(server.clone()).await;
    let mut second = connect(format!("127.0.0.1:{}", closed_port())).await;
    assert_eq!(
        (first.transport(), second.transport()),
        (WmiTransport::WinRm, WmiTransport::Dcom)
    );
    for (query, changing) in [
        ("SELECT * FROM Win32_BIOS", ""),
        ("SELECT * FROM Win32_ComputerSystem", ""),
        ("SELECT * FROM Win32_Processor", "LoadPercentage"),
        ("SELECT * FROM Win32_LogicalDisk", "FreeSpace"),
        ("SELECT * FROM Win32_NetworkAdapterConfiguration", ""),
        ("SELECT * FROM Win32_VideoController", ""),
        ("SELECT * FROM Win32_PhysicalMemory", ""),
        ("SELECT * FROM Win32_Printer", ""),
        ("SELECT * FROM Win32_Share", ""),
        ("SELECT * FROM Win32_Group WHERE LocalAccount = 'True'", ""),
        ("SELECT * FROM Win32_QuickFixEngineering", ""),
        ("SELECT * FROM Win32_LogicalDiskToPartition", ""),
        (
            "SELECT Caption, InstallDate, MUILanguages FROM Win32_OperatingSystem",
            "",
        ),
        (
            "SELECT Name, State, DelayedAutoStart FROM Win32_Service WHERE StartMode = 'Auto'",
            "",
        ),
        (
            "ASSOCIATORS OF {Win32_DiskPartition.DeviceID='Disk #0, Partition #0'} WHERE ResultClass = Win32_DiskDrive",
            "",
        ),
    ] {
        let expected = second.query(query).await.expect(query);
        let actual = first.query(query).await.expect(query);
        assert_eq!(expected.len(), actual.len(), "{query}");
        for (expected, actual) in expected.iter().zip(&actual) {
            assert_eq!(expected.class_name(), actual.class_name(), "{query}");
            let values = |row| Row::properties(row).filter(|p| p.0 != changing).collect::<Vec<_>>();
            for (expected, actual) in values(expected).iter().zip(&values(actual)) {
                assert_eq!(expected, actual, "{query}");
            }
            assert_eq!(values(expected).len(), values(actual).len(), "{query}");
        }
    }
}
