//! The runtime-agnostic WMI client against ironwmi-server's DCOM side on a local port, directly and through
//! ironmsrpc-proxy's relay with ironwmi-proxy's WMI filter, with no Windows machine.

use std::io;
use std::sync::{Arc, Mutex};

use ironmsrpc_proxy::Relay;
use ironwmi_async::connector::Login;
use ironwmi_async::ironmsrpc_async::connector::{
    AuthPackage, BindConfig, Binder, Credentials, KdcClient, LocalBoxFuture, SspiProvider,
};
use ironwmi_async::ironmsrpc_async::pdu::AuthLevel;
use ironwmi_async::pdu::WbemStatus;
use ironwmi_async::pdu::inspect::WmiCall;
use ironwmi_async::wmio::CimValue;
use ironwmi_async::{Connect, DcomClient, MakeBinder, WmiClient};
use ironwmi_proxy::dcom::{ACCESS_DENIED, WmiFilter};
use ironwmi_server::compat::TokioIo;
use ironwmi_server::wsman::{Instance, Value};
use ironwmi_server::{Repository, ServerConfig, WmiDcomServer};

const NAMESPACE: &str = "root\\cimv2";

/// The port DCOM clients reach the object resolver on.
const RESOLVER_PORT: u16 = 135;

async fn server() -> WmiDcomServer {
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("ironwmi test OS".into())),
    );
    repository.add(
        "root\\cimv2\\security",
        Instance::new("Win32_Tpm", "").with("IsEnabled_InitialValue", Value::Text("true".into())),
    );
    for i in 0..3 {
        repository.add(
            NAMESPACE,
            Instance::new("Win32_Process", "").with("Name", Value::Text(format!("p{i}.exe"))),
        );
    }
    WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server")
}

fn make_binder(level: AuthLevel) -> MakeBinder {
    let mut credentials = Credentials::new("TEST\\alice", "s3cret!");
    credentials.package = AuthPackage::Ntlm;
    Box::new(move |interfaces| {
        let config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
        let provider = SspiProvider::new(&credentials, "host/testserver", Arc::new(KdcClient))?;
        Binder::with_security(config, Box::new(provider))
    })
}

/// To the test server: the resolver's port is the server's, like every port its bindings name.
async fn connect_local(server_port: u16, port: u16) -> io::Result<tokio::net::TcpStream> {
    let port = if port == RESOLVER_PORT { server_port } else { port };
    tokio::net::TcpStream::connect(("127.0.0.1", port)).await
}

struct LocalConnect(u16);

impl Connect for LocalConnect {
    type Stream = TokioIo<tokio::net::TcpStream>;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move { Ok(TokioIo(connect_local(self.0, port).await?)) })
    }
}

/// Each port through the relay with a WMI filter that refuses queries on processes.
struct FilteredConnect {
    server_port: u16,
    calls: Arc<Mutex<Vec<WmiCall>>>,
}

impl Connect for FilteredConnect {
    type Stream = TokioIo<tokio::io::DuplexStream>;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move {
            let server = connect_local(self.server_port, port).await?;
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let calls = Arc::clone(&self.calls);
            let filter = WmiFilter::new(move |call: &WmiCall| {
                calls.lock().expect("calls").push(call.clone());
                match call {
                    WmiCall::ExecQuery { query, .. } if query.contains("Win32_Process") => Err(ACCESS_DENIED),
                    _ => Ok(()),
                }
            });
            tokio::spawn(ironmsrpc_proxy::relay_streams(gateway, server, Relay::new(filter)));
            Ok(TokioIo(client))
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn runtime_agnostic_client() {
    let server = server().await;
    let dcom = DcomClient::new(
        LocalConnect(server.address().port()),
        make_binder(AuthLevel::PKT_PRIVACY),
        None,
    );
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("login");
    let os = client
        .query_instances("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(os.len(), 1);
    assert_eq!(os[0].get("Caption").and_then(CimValue::as_str), Some("ironwmi test OS"));
    assert_eq!(client.instances("Win32_Process").await.expect("instances").len(), 3);
    let error = client
        .get_instance("Win32_Process.Name=\"none\"")
        .await
        .expect_err("missing");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    // The class of a full path, whose server can have dots.
    for server in [".", "server.example.com", "192.0.2.1"] {
        let path = format!("\\\\{server}\\{NAMESPACE}:Win32_OperatingSystem=@");
        let error = client
            .call_method(&path, "Reboot", [])
            .await
            .expect_err("no such method");
        assert!(
            error.to_string().contains("Win32_OperatingSystem has no method Reboot"),
            "{path}: {error}"
        );
    }
    client.close().await.expect("close");
}

/// At packet integrity the relay reads each WMI call to the test server: the login namespace and the WQL are
/// seen, and the policy refuses queries on processes.
#[tokio::test(flavor = "multi_thread")]
async fn wmi_filter_on_a_relay() {
    let server = server().await;
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dcom = DcomClient::new(
        FilteredConnect {
            server_port: server.address().port(),
            calls: Arc::clone(&calls),
        },
        make_binder(AuthLevel::PKT_INTEGRITY),
        None,
    );
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("login through the relay");
    let os = client
        .query_instances("SELECT Caption FROM Win32_OperatingSystem")
        .await
        .expect("allowed query");
    assert_eq!(os.len(), 1);
    client
        .query_instances("SELECT * FROM Win32_Process")
        .await
        .expect_err("denied query");
    let calls = calls.lock().expect("calls").clone();
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, WmiCall::Login { namespace } if namespace.eq_ignore_ascii_case("//./root/cimv2"))),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, WmiCall::ExecQuery { query, .. } if query.contains("Win32_OperatingSystem"))),
        "{calls:?}"
    );
}

/// A refresher through the runtime-agnostic client: an enumeration of a class the repository defines is
/// refreshed remotely, an object without a class is read by the client.
#[tokio::test(flavor = "multi_thread")]
async fn refresher() {
    let mut repository = Repository::new();
    repository
        .add_class(
            NAMESPACE,
            r#"<CLASS NAME="Test_Counter"><PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY><PROPERTY NAME="Value" TYPE="uint32"></PROPERTY></CLASS>"#,
        )
        .expect("class");
    repository.add(
        NAMESPACE,
        Instance::new("Test_Counter", "")
            .with("Name", Value::Text("a".into()))
            .with("Value", Value::Text("7".into())),
    );
    repository.add(
        NAMESPACE,
        Instance::new("Win32_OperatingSystem", "").with("Caption", Value::Text("ironwmi test OS".into())),
    );
    let server = WmiDcomServer::start(ServerConfig::with_user("alice", "s3cret!"), repository)
        .await
        .expect("server");
    let dcom = DcomClient::new(
        LocalConnect(server.address().port()),
        make_binder(AuthLevel::PKT_PRIVACY),
        None,
    );
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("login");
    let mut refresher = client.refresher().await.expect("refresher");
    let counters = refresher.add_enum("Test_Counter").await.expect("enum");
    let os = refresher
        .add_object("Win32_OperatingSystem.Caption=\"ironwmi test OS\"")
        .await
        .expect("object");
    assert_eq!(refresher.is_remote(counters), Some(true));
    assert_eq!(refresher.is_remote(os), Some(false));
    let refreshed = refresher.refresh().await.expect("refresh");
    assert_eq!(refreshed.len(), 2);
    assert_eq!(refreshed[0].instances[0].get("Value"), Some(&CimValue::Uint32(7)));
    assert_eq!(
        refreshed[1].instances[0].get("Caption").and_then(CimValue::as_str),
        Some("ironwmi test OS")
    );
    refresher.close().await.expect("close");
    client.close().await.expect("close");
}

/// `SetClientInfo` at the login, and `IWbemBackupRestore(Ex)` through the runtime-agnostic client.
#[tokio::test(flavor = "multi_thread")]
async fn client_info_and_backup() {
    let server = server().await;
    let dcom = || {
        DcomClient::new(
            LocalConnect(server.address().port()),
            make_binder(AuthLevel::PKT_PRIVACY),
            None,
        )
    };
    let client = WmiClient::connect_with(dcom(), Login::new(NAMESPACE).with_client_info("BROWSER", 7))
        .await
        .expect("login");
    assert_eq!(server.client_infos(), [("BROWSER".to_owned(), 7)]);
    let admin = ironwmi_async::WmiBackupRestore::connect_with(dcom())
        .await
        .expect("WbemBackupRestore");
    admin.backup("C:\\wmi.rec").await.expect("backup");
    admin.pause().await.expect("pause");
    admin.resume().await.expect("resume");
    admin.restore("C:\\wmi.rec").await.expect("restore");
    assert_eq!(server.backups(), ["c:\\wmi.rec"]);
    admin.close().await.expect("close");
    // The restore ended the connection of the login: closing it may fail.
    drop(client.close().await);
}

/// Semisynchronous calls (`IWbemCallResult`), which the browser uses in place of asynchronous ones.
#[tokio::test(flavor = "multi_thread")]
async fn semisynchronous_calls() {
    use ironwmi_async::connector::Poll;

    let server = server().await;
    let dcom = DcomClient::new(
        LocalConnect(server.address().port()),
        make_binder(AuthLevel::PKT_PRIVACY),
        None,
    );
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE))
        .await
        .expect("login");

    let pending = client
        .get_object_semisync("Win32_OperatingSystem=@")
        .await
        .expect("GetObject");
    let Poll::Ready(Some(object)) = pending.object(-1).await.expect("object") else {
        panic!("no object");
    };
    let instance = object.object.as_instance().expect("an instance");
    assert_eq!(
        instance.get("Caption").and_then(CimValue::as_str),
        Some("ironwmi test OS")
    );
    pending.release().await.expect("release");

    let pending = client
        .get_object_semisync("Win32_Process.Name=\"none\"")
        .await
        .expect("GetObject starts");
    let error = pending.status(0).await.expect_err("missing");
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_NOT_FOUND));
    pending.release().await.expect("release");

    let pending = client
        .delete_instance_semisync("Win32_Process.Name=\"p0.exe\"")
        .await
        .expect("DeleteInstance");
    assert_eq!(
        pending.status(0).await.expect("status"),
        Poll::Ready(WbemStatus::WBEM_S_NO_ERROR)
    );
    pending.release().await.expect("release");
    assert_eq!(client.instances("Win32_Process").await.expect("instances").len(), 2);

    let pending = client.open_namespace_semisync("security").await.expect("OpenNamespace");
    let Poll::Ready(security) = pending.client(-1).await.expect("services") else {
        panic!("not ready");
    };
    pending.release().await.expect("release");
    assert_eq!(security.instances("Win32_Tpm").await.expect("instances").len(), 1);
    let pending = client.open_namespace_semisync("nowhere").await.expect("call result");
    let Err(error) = pending.client(-1).await else {
        panic!("a missing namespace opened");
    };
    assert_eq!(error.status(), Some(WbemStatus::WBEM_E_INVALID_NAMESPACE));
    pending.release().await.expect("release");
    client.close().await.expect("close");
}

/// Through ironwmi-server's `/jet/jmux` stand-in, over a WebSocket, as ironwmi-web does in a browser: the
/// resolver (135) and the exporter's port are channels to the server's name.
#[tokio::test(flavor = "multi_thread")]
async fn through_jmux() {
    use ironwmi_async::JmuxConnect;
    use ironwmi_async::ironmsrpc_async::jmux;
    use ironwmi_server::JmuxForwarder;

    let server = server().await;
    let gateway = JmuxForwarder::start("dcomtest", server.address(), Some("token".to_owned()))
        .await
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(gateway.address()).await.unwrap();
    let refused = ironwmi_winrm::websocket::connect(TokioIo(tcp), "gateway", "/jet/jmux?token=wrong").await;
    assert!(refused.is_err(), "a wrong token is refused");

    let tcp = tokio::net::TcpStream::connect(gateway.address()).await.unwrap();
    let socket = ironwmi_winrm::websocket::connect(TokioIo(tcp), "gateway", "/jet/jmux?token=token")
        .await
        .unwrap();
    let (mux, driver) = jmux::connect(socket);
    let driver = tokio::spawn(driver);
    let connect = JmuxConnect {
        jmux: mux,
        host: "dcomtest".to_owned(),
    };
    let dcom = DcomClient::new(connect, make_binder(AuthLevel::PKT_PRIVACY), None);
    let client = WmiClient::connect_with(dcom, Login::new(NAMESPACE)).await.unwrap();
    let processes = client.query_instances("SELECT * FROM Win32_Process").await.unwrap();
    assert_eq!(processes.len(), 3);
    client.close().await.unwrap();
    assert!(gateway.channels() >= 2, "resolver and exporter channels");
    driver.abort();
}
