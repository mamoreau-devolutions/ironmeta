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
