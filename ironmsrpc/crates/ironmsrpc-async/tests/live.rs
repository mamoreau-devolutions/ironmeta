//! The browser's path, natively, against a Windows server: the client over a WebSocket through the
//! `/jet/fwd/tcp` stand-in to the endpoint mapper, NTLM, and Kerberos with the KDC reached only through a KDC
//! proxy, asynchronously. Needs `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`; the
//! Kerberos part also `IRONMSRPC_TEST_KDC_PROXY` and `IRONMSRPC_TEST_KDC_PROXY_CA`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{WsClient, start_gateway};
use ironmsrpc_async::connector::{
    AsyncNetworkClient, AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider,
};
use ironmsrpc_async::{AsyncRpcClient, Error, epm};
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::kdc_proxy::{KdcNetworkClient, KdcProxyOptions};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

async fn through_gateway(
    gateway: std::net::SocketAddr,
    credentials: &Credentials,
    spn: &str,
    network: Option<&dyn AsyncNetworkClient>,
) {
    let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let provider = SspiProvider::new(credentials, spn, Arc::new(KdcClient)).unwrap();
    let binder = Binder::with_security(config, Box::new(provider)).unwrap();
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000002?token=live")
        .await
        .unwrap();
    let mut rpc = AsyncRpcClient::bind(socket, binder, network)
        .await
        .unwrap_or_else(|e| panic!("{:?} bind through the gateway: {e}", credentials.package));
    assert_eq!(rpc.association().auth_level(), AuthLevel::PKT_PRIVACY);
    match epm::map_tcp(&mut rpc, epm::EPM).await {
        Ok(_) | Err(Error::EndpointNotFound) => {}
        Err(e) => panic!("ept_map: {e}"),
    }
    rpc.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn live_through_a_gateway_websocket() {
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let target = tokio::net::lookup_host((server.as_str(), epm::EPM_PORT))
        .await
        .unwrap()
        .find(std::net::SocketAddr::is_ipv4)
        .expect("the server resolves");
    let (gateway, _) = start_gateway(target, 1400).await;
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));

    let mut ntlm = Credentials::new(user.clone(), password.clone());
    ntlm.package = AuthPackage::Ntlm;
    through_gateway(gateway, &ntlm, &spn, None).await;

    let (Some(proxy), Some(ca)) = (env("IRONMSRPC_TEST_KDC_PROXY"), env("IRONMSRPC_TEST_KDC_PROXY_CA")) else {
        return;
    };
    let ca = std::fs::read(ca).expect("the KDC proxy's CA certificate");
    let network = KdcNetworkClient::new(
        KdcProxyOptions::default()
            .with_exclude_system_roots(true)
            .with_ca_certificate(ca),
    );
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let mut credentials = Credentials::new(user.clone(), password.clone()).with_kdc_url(proxy.clone());
        credentials.package = package;
        through_gateway(gateway, &credentials, &spn, Some(&network)).await;
    }
}

/// RPC over HTTP v2 to the endpoint mapper's `ncacn_http` port 593 (a domain controller listens there), on two
/// connections, with NTLM packet privacy.
#[tokio::test(flavor = "multi_thread")]
async fn live_rpc_over_http() {
    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let connect = tokio::net::TcpStream::connect((server.as_str(), 593));
    let Ok(Ok(out_channel)) = tokio::time::timeout(std::time::Duration::from_secs(3), connect).await else {
        // Not every server listens on 593: only a domain controller does by default.
        return;
    };
    let in_channel = tokio::net::TcpStream::connect((server.as_str(), 593)).await.unwrap();
    let stream = ironmsrpc_async::http::HttpStream::direct(common::Compat(out_channel), common::Compat(in_channel))
        .await
        .expect("virtual connection");
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    let mut credentials = Credentials::new(user, password);
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let provider = SspiProvider::new(&credentials, &spn, Arc::new(KdcClient)).unwrap();
    let binder = Binder::with_security(config, Box::new(provider)).unwrap();
    let mut rpc = AsyncRpcClient::bind(stream, binder, None)
        .await
        .expect("bind over HTTP v2");
    for _ in 0..20 {
        match epm::map_tcp(&mut rpc, epm::EPM).await {
            Ok(_) | Err(Error::EndpointNotFound) => {}
            Err(e) => panic!("ept_map over HTTP v2: {e}"),
        }
    }
    rpc.close().await.unwrap();
}
