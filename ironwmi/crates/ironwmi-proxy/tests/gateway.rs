//! The proxy as Devolutions Gateway would host it: a client WebSocket (as the gateway accepts it) served by a
//! `ProxyHandler`, which checks requests and forwards them with its own credentials to ironwmi-server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../ironwmi-tokio/tests/common/loopback.rs"]
mod loopback;

use ironwmi_proxy::{Decision, ProxyHandler};
use ironwmi_server::compat::{FuturesIo, TokioIo};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::inspect::{Operation, RequestInfo};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmConnector};
use ironwmi_winrm::websocket;
use ironwmi_winrm::{AuthPackage, NoKdc, Target, WinRmClient};
use loopback::tcp_pair;

const NAMESPACE: &str = "root\\cimv2";

#[tokio::test(flavor = "multi_thread")]
async fn websocket_client_through_the_proxy() {
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("System".into()))
            .with("Handle", Value::Text("4".into())),
    );
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let upstream = WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "server secret".to_owned()),
    );
    let policy = |_: &str, request: &RequestInfo, _: &str| {
        if request.operation == Operation::Delete {
            Decision::Deny("read-only session".into())
        } else {
            Decision::Allow
        }
    };
    let handler = ProxyHandler::new(ServerConfig::with_user("alice", "proxy secret"), upstream, policy);

    // The gateway side: accept the WebSocket, hand its byte stream to the proxy.
    let (tcp, accepted) = tcp_pair().await;
    tokio::spawn(async move {
        let (ws, _path) = websocket::accept(TokioIo(accepted)).await.unwrap();
        handler.serve(FuturesIo(ws), None).await
    });

    // The browser side: a WebSocket and the runtime-agnostic client, with the proxy's account.
    let ws = websocket::connect(TokioIo(tcp), "gateway:7171", "/jet/fwd/tcp/1?token=t")
        .await
        .unwrap();
    let credentials = Credentials::new("alice".to_owned(), "proxy secret".to_owned()).with_package(AuthPackage::Ntlm);
    let target = Target::http("gateway:7171");
    let mut client = WinRmClient::connect(ws, &target, &credentials, NAMESPACE, &mut NoKdc)
        .await
        .expect("authenticate to the proxy over the WebSocket");
    let processes = client.query("SELECT * FROM Win32_Process").await.unwrap();
    assert_eq!(processes[0].text("Name"), Some("System"));
    let denied = client
        .delete("Win32_Process", &[("Handle", "4")])
        .await
        .expect_err("denied by the policy");
    assert!(denied.to_string().contains("read-only session"), "{denied}");
    // Still usable after a denial, and the server still has the instance.
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 1);
    client.close().await.unwrap();
}
