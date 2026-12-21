//! Live tests against a Windows server, over TCP with no runtime in the client: WMI through the
//! runtime-agnostic DCOM client, and through ironmsrpc-proxy's relay with ironwmi-proxy's WMI filter. They do
//! nothing unless `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER` (`DOMAIN\user`, an administrator) and
//! `IRONWMI_TEST_PASSWORD` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::sync::{Arc, Mutex};

use ironmsrpc_proxy::Relay;
use ironwmi_async::connector::Login;
use ironwmi_async::ironmsrpc_async::connector::{
    BindConfig, Binder, Credentials, KdcClient, LocalBoxFuture, SspiProvider,
};
use ironwmi_async::ironmsrpc_async::pdu::AuthLevel;
use ironwmi_async::pdu::inspect::WmiCall;
use ironwmi_async::wmio::CimValue;
use ironwmi_async::{Connect, DcomClient, MakeBinder, WmiClient};
use ironwmi_proxy::dcom::{ACCESS_DENIED, WmiFilter};
use ironwmi_server::compat::TokioIo;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn target() -> Option<(String, Credentials)> {
    let server = env("IRONWMI_TEST_SERVER")?;
    Some((
        server,
        Credentials::new(env("IRONWMI_TEST_USER")?, env("IRONWMI_TEST_PASSWORD")?),
    ))
}

fn make_binder(server: &str, credentials: Credentials, level: AuthLevel) -> MakeBinder {
    let spn = format!("host/{server}");
    Box::new(move |interfaces| {
        let config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
        let provider = SspiProvider::new(&credentials, &spn, Arc::new(KdcClient))?;
        Binder::with_security(config, Box::new(provider))
    })
}

/// Each port straight over TCP.
struct TcpConnect(String);

impl Connect for TcpConnect {
    type Stream = TokioIo<tokio::net::TcpStream>;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move { Ok(TokioIo(tokio::net::TcpStream::connect((self.0.as_str(), port)).await?)) })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wmi_over_runtime_agnostic_dcom() {
    let Some((server, credentials)) = target() else { return };
    let dcom = DcomClient::new(
        TcpConnect(server.clone()),
        make_binder(&server, credentials, AuthLevel::PKT_PRIVACY),
        None,
    );
    let client = WmiClient::connect_with(dcom.clone(), Login::new("root\\cimv2"))
        .await
        .expect("login");
    let os = client
        .query_instances("SELECT * FROM Win32_OperatingSystem")
        .await
        .expect("query");
    assert_eq!(os.len(), 1);
    let caption = os[0].get("Caption").and_then(CimValue::as_str).expect("Caption");
    assert!(caption.contains("Windows"), "{caption}");

    // Smart enumeration across pages, then a GetObject and a method call.
    let mut results = client
        .exec_query(
            &ironwmi_async::connector::Query::new("SELECT Name FROM Win32_Service"),
            25,
        )
        .await
        .expect("ExecQuery");
    let mut services = 0;
    while let Some(page) = results.next_page().await.expect("page") {
        services += page.objects.len();
    }
    assert!(services > 25, "{services}");
    let winmgmt = client
        .get_instance(r#"Win32_Service.Name="Winmgmt""#)
        .await
        .expect("GetObject");
    assert_eq!(winmgmt.get("State").and_then(CimValue::as_str), Some("Running"));
    let output = client
        .call_method(r#"Win32_Service.Name="Winmgmt""#, "InterrogateService", [])
        .await
        .expect("ExecMethod")
        .expect("output parameters");
    assert!(output.get("ReturnValue").is_some());

    let mut events = client
        .exec_notification_query(&ironwmi_async::connector::NotificationQuery::new(
            "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'",
        ))
        .await
        .expect("ExecNotificationQuery");
    events.next_events(1, 100).await.expect("no event yet");
    events.close().await.expect("close the subscription");

    assert!(dcom.ping().await.expect("ping"));
    client.close().await.expect("close");
}

/// What the browser session's `createInstance`, `updateInstance`, `deleteInstance` and `openNamespace` do:
/// `PutInstance` with `WBEM_FLAG_CREATE_ONLY` (refused for an existing instance), then `WBEM_FLAG_UPDATE_ONLY`
/// on the fetched instance, `DeleteInstance`, and `OpenNamespace`.
#[tokio::test(flavor = "multi_thread")]
async fn instances_and_namespaces_over_runtime_agnostic_dcom() {
    use ironwmi_async::connector::PutInstance;
    use ironwmi_async::pdu::flags;

    let Some((server, credentials)) = target() else { return };
    let dcom = DcomClient::new(
        TcpConnect(server.clone()),
        make_binder(&server, credentials, AuthLevel::PKT_PRIVACY),
        None,
    );
    let client = WmiClient::connect_with(dcom, Login::new("root\\cimv2"))
        .await
        .expect("login");
    let name = format!("IRONWMI_ASYNC_{}", std::process::id());
    let path = format!("Win32_Environment.Name=\"{name}\",UserName=\"<SYSTEM>\"");
    let mut variable = client
        .get_class("Win32_Environment")
        .await
        .expect("class")
        .spawn_instance();
    variable.set("Name", CimValue::String(name.clone())).expect("Name");
    variable
        .set("UserName", CimValue::String("<SYSTEM>".into()))
        .expect("UserName");
    variable
        .set("VariableValue", CimValue::String("created".into()))
        .expect("VariableValue");
    let mut create = PutInstance::new(variable);
    create.flags = flags::CREATE_ONLY;
    client.put_instance(&create).await.expect("create");
    client
        .put_instance(&create)
        .await
        .expect_err("CREATE_ONLY refuses an existing instance");

    let mut stored = client.get_instance(&path).await.expect("stored");
    stored
        .set("VariableValue", CimValue::String("updated".into()))
        .expect("VariableValue");
    let mut update = PutInstance::new(stored);
    update.flags = flags::UPDATE_ONLY;
    client.put_instance(&update).await.expect("update");
    let stored = client.get_instance(&path).await.expect("updated");
    assert_eq!(stored.get("VariableValue").and_then(CimValue::as_str), Some("updated"));
    client.delete_instance(&path).await.expect("delete");
    client
        .put_instance(&update)
        .await
        .expect_err("UPDATE_ONLY refuses a missing instance");

    // OpenNamespace is relative to the namespace of the client: open a child of root\\cimv2.
    let children = client
        .query_instances("SELECT Name FROM __NAMESPACE")
        .await
        .expect("child namespaces");
    let child = children
        .iter()
        .find_map(|namespace| namespace.get("Name").and_then(CimValue::as_str))
        .expect("a child namespace")
        .to_owned();
    let standard = client.open_namespace(&child).await.expect("OpenNamespace");
    assert!(
        standard
            .namespace()
            .to_ascii_lowercase()
            .ends_with(&child.to_ascii_lowercase()),
        "{}",
        standard.namespace()
    );
    standard
        .query_instances("SELECT Name FROM __NAMESPACE")
        .await
        .expect("query in the child namespace");
    standard.close().await.expect("close the namespace");
    client.close().await.expect("close");
}

/// Each port through ironmsrpc-proxy's relay with a WMI filter, as a gateway would filter its JMUX channels.
struct FilteredConnect {
    server: String,
    calls: Arc<Mutex<Vec<WmiCall>>>,
}

impl Connect for FilteredConnect {
    type Stream = TokioIo<tokio::io::DuplexStream>;

    fn connect(&self, port: u16) -> LocalBoxFuture<'_, io::Result<Self::Stream>> {
        Box::pin(async move {
            let server = tokio::net::TcpStream::connect((self.server.as_str(), port)).await?;
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let calls = Arc::clone(&self.calls);
            let filter = WmiFilter::new(move |call: &WmiCall| {
                calls.lock().unwrap().push(call.clone());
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

/// At packet integrity the relay reads each WMI call: the login namespace and the WQL are seen, and the policy
/// refuses queries on processes. At packet privacy the stubs are sealed and the filter denies every WMI call.
#[tokio::test(flavor = "multi_thread")]
async fn wmi_filter_on_a_live_relay() {
    let Some((server, credentials)) = target() else { return };
    let calls = Arc::new(Mutex::new(Vec::new()));
    let connect = FilteredConnect {
        server: server.clone(),
        calls: Arc::clone(&calls),
    };
    let dcom = DcomClient::new(
        connect,
        make_binder(&server, credentials.clone(), AuthLevel::PKT_INTEGRITY),
        None,
    );
    let client = WmiClient::connect_with(dcom, Login::new("root\\cimv2"))
        .await
        .expect("login through the relay");
    let os = client
        .query_instances("SELECT Caption FROM Win32_OperatingSystem")
        .await
        .expect("allowed query");
    assert_eq!(os.len(), 1);
    let denied = client
        .query_instances("SELECT * FROM Win32_Process")
        .await
        .expect_err("denied query");
    assert!(
        denied.to_string().contains('5') || denied.to_string().to_lowercase().contains("denied"),
        "{denied}"
    );
    // On a signed association a dropped request breaks the sequence numbers of the security context: the
    // relay sends the fault, then closes that connection.
    assert!(client.close().await.is_err());
    let calls = calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, WmiCall::Login { namespace } if namespace.replace('\\', "/").to_lowercase().ends_with("root/cimv2"))),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, WmiCall::ExecQuery { query, .. } if query.contains("Win32_OperatingSystem"))),
        "{calls:?}"
    );

    // Sealed, the filter cannot read the login and denies it.
    let sealed = DcomClient::new(
        FilteredConnect {
            server: server.clone(),
            calls: Arc::new(Mutex::new(Vec::new())),
        },
        make_binder(&server, credentials, AuthLevel::PKT_PRIVACY),
        None,
    );
    assert!(
        WmiClient::connect_with(sealed, Login::new("root\\cimv2"))
            .await
            .is_err()
    );
}
