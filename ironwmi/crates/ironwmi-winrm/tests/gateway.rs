//! The runtime-agnostic client over a WebSocket through a `/jet/fwd/tcp` stand-in to ironwmi-server, and to a
//! Windows server when the live variables are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_server::compat::TokioIo;
use ironwmi_server::{JetForwarder, Repository, ServerConfig, WinRmServer};
use ironwmi_winrm::websocket::{self, WebSocketStream};
use ironwmi_winrm::wsman::{Instance, Value};
use ironwmi_winrm::{AuthPackage, Credentials, NoKdc, Target, WinRmClient};
use tokio::net::TcpStream;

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
    repository.set_keys(NAMESPACE, "Win32_Environment", &["Name", "UserName"]);
    WinRmServer::start(ServerConfig::with_user("alice", "secret"), repository)
        .await
        .unwrap()
}

/// A WebSocket to the stand-in, as a browser would open it.
async fn open(jet: &JetForwarder, token: &str) -> std::io::Result<WebSocketStream<TokioIo<TcpStream>>> {
    let tcp = TcpStream::connect(jet.address()).await?;
    websocket::connect(
        TokioIo(tcp),
        &jet.address().to_string(),
        &JetForwarder::path("00000000-0000-0000-0000-000000000001", token),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn winrm_over_a_websocket() {
    let server = server().await;
    let jet = JetForwarder::start(server.address(), Some("token".to_owned()))
        .await
        .unwrap();
    let ws = open(&jet, "token").await.expect("WebSocket");
    let credentials = Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm);
    let target = Target::http(&server.address().to_string());
    let mut client = WinRmClient::connect(ws, &target, &credentials, NAMESPACE, &mut NoKdc)
        .await
        .expect("authenticate through the stand-in");
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    client.set_batch_size(1);
    assert_eq!(client.query("SELECT Name FROM Win32_Process").await.unwrap().len(), 2);
    let system = client.get("Win32_Process", &[("Handle", "4")]).await.unwrap();
    assert_eq!(system.text("Name"), Some("System"));
    let output = client
        .invoke("Win32_Process", &[("Handle", "100")], "Terminate", &[])
        .await
        .unwrap();
    assert_eq!(output.text("ReturnValue"), Some("0"));

    // What the browser session's create, put, delete and subscribe send, through the WebSocket.
    let selectors = [("Name", "IRONWMI"), ("UserName", "<SYSTEM>")];
    let reference = client
        .create(
            "Win32_Environment",
            &[
                ("Name", Value::Text("IRONWMI".into())),
                ("UserName", Value::Text("<SYSTEM>".into())),
                ("VariableValue", Value::Text("1".into())),
            ],
        )
        .await
        .unwrap();
    assert!(
        reference.resource_uri.ends_with("Win32_Environment"),
        "{}",
        reference.resource_uri
    );
    let updated = client
        .put(
            "Win32_Environment",
            &selectors,
            &[("VariableValue", Value::Text("2".into()))],
        )
        .await
        .unwrap();
    assert_eq!(updated.text("VariableValue"), Some("2"));
    client.delete("Win32_Environment", &selectors).await.unwrap();
    assert!(client.get("Win32_Environment", &selectors).await.is_err());
    let mut subscription = client
        .subscribe("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'")
        .await
        .unwrap();
    server.repository().lock().unwrap().raise_event(
        NAMESPACE,
        Instance::new("__InstanceCreationEvent", "").with(
            "TargetInstance",
            Value::Instance(Instance::new("Win32_Process", "").with("Name", Value::Text("notepad.exe".into()))),
        ),
    );
    let events = client.next_events(&mut subscription, 10, 100).await.unwrap();
    assert_eq!(events.len(), 1);
    client.unsubscribe(subscription).await.unwrap();

    assert!(client.is_usable());
    client.close().await.unwrap();
    assert_eq!(jet.connections(), 1);

    // A wrong token is refused before any byte reaches the server.
    let refused = open(&jet, "wrong").await.expect_err("bad token");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused, "{refused}");
    assert_eq!(jet.connections(), 1);

    // Wrong credentials fail authentication through the pipe.
    let ws = open(&jet, "token").await.unwrap();
    let wrong = Credentials::new("alice".to_owned(), "nope".to_owned()).with_package(AuthPackage::Ntlm);
    WinRmClient::connect(ws, &target, &wrong, NAMESPACE, &mut NoKdc)
        .await
        .expect_err("wrong password");
}

/// The same client straight over TCP.
#[tokio::test(flavor = "multi_thread")]
async fn winrm_over_tcp() {
    let server = server().await;
    let tcp = TokioIo(TcpStream::connect(server.address()).await.unwrap());
    let credentials = Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm);
    let target = Target::http(&server.address().to_string());
    let mut client = WinRmClient::connect(tcp, &target, &credentials, NAMESPACE, &mut NoKdc)
        .await
        .unwrap();
    let identity = client.identify().await.unwrap();
    assert!(!identity.product_vendor.is_empty());
    let mut subscription = client
        .subscribe("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'")
        .await
        .unwrap();
    client.next_events(&mut subscription, 1, 100).await.unwrap();
    client.unsubscribe(subscription).await.unwrap();
}

/// Through the stand-in to a Windows server (`IRONWMI_WINRM_SERVER`, `IRONWMI_TEST_USER`,
/// `IRONWMI_TEST_PASSWORD`): NTLM, and Kerberos when `IRONWMI_TEST_KDC_PROXY` and `IRONWMI_TEST_KDC_PROXY_CA`
/// give a KDC proxy, as a browser behind the gateway would use.
#[tokio::test(flavor = "multi_thread")]
async fn through_the_stand_in_to_windows() {
    let (Ok(server), Ok(user), Ok(password)) = (
        std::env::var("IRONWMI_WINRM_SERVER"),
        std::env::var("IRONWMI_TEST_USER"),
        std::env::var("IRONWMI_TEST_PASSWORD"),
    ) else {
        return;
    };
    let target = Target::http(&server);
    let address = tokio::net::lookup_host((target.server.as_str(), target.port))
        .await
        .unwrap()
        .next()
        .unwrap();
    let jet = JetForwarder::start(address, None).await.unwrap();
    let ntlm = Credentials::new(user.clone(), password.clone()).with_package(AuthPackage::Ntlm);
    let mut client = WinRmClient::connect(open(&jet, "x").await.unwrap(), &target, &ntlm, NAMESPACE, &mut NoKdc)
        .await
        .expect("NTLM through the stand-in");
    assert_eq!(
        client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .unwrap()
            .len(),
        1
    );
    client.close().await.unwrap();

    let (Ok(proxy), Ok(ca)) = (
        std::env::var("IRONWMI_TEST_KDC_PROXY"),
        std::env::var("IRONWMI_TEST_KDC_PROXY_CA"),
    ) else {
        return;
    };
    let network = ironwmi_tokio::KdcProxyConfig {
        ca_certificate: Some(std::fs::read(ca).unwrap()),
        ..ironwmi_tokio::KdcProxyConfig::default()
    }
    .network_client();
    let kerberos = Credentials::new(user, password)
        .with_package(AuthPackage::Kerberos)
        .with_kdc_url(proxy);
    let mut kdc = ironwmi_winrm::Blocking(network.as_ref());
    let mut client = WinRmClient::connect(open(&jet, "x").await.unwrap(), &target, &kerberos, NAMESPACE, &mut kdc)
        .await
        .expect("Kerberos through the stand-in and the KDC proxy");
    assert_eq!(
        client
            .query("SELECT Caption FROM Win32_OperatingSystem")
            .await
            .unwrap()
            .len(),
        1
    );
    client.close().await.unwrap();
}
