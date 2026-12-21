//! Live tests against a Windows server. They do nothing unless `IRONMSRPC_TEST_SERVER` is set (a domain
//! controller), and the authenticated ones also need `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and
//! `IRONMSRPC_TEST_PASSWORD`, of an administrator for DCOM. `IRONMSRPC_TEST_RPC_PROXY` names an RPC over HTTP
//! proxy (IIS `/rpc/rpcproxy.dll` over plain HTTP, with Windows authentication) that lets clients reach the
//! server's port 593; with `IRONMSRPC_TEST_KDC` (`tcp://dc:88`) and a `user@REALM` user, the test authenticates
//! to it with Kerberos. `IRONMSRPC_TEST_RPC_PROXY_HTTPS` (a port) tests it over HTTPS, with channel binding (and
//! with Kerberos too, given the KDC).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::future::Future;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::IID_IUNKNOWN;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::{Error, RpcClient, epm};

const DRSUAPI: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xE3514235,
        0x4B06,
        0x11D1,
        [0xAB, 0x04, 0x00, 0xC0, 0x4F, 0xC2, 0xDC, 0xD2],
    ),
    4,
    0,
);
const CLSID_WBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0x8BC3_F05E,
    0xD86B,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
const IID_IWBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0xF309_AD18,
    0xD86A,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn server() -> Option<String> {
    let server = env("IRONMSRPC_TEST_SERVER")?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    Some(server)
}

fn user() -> Option<(String, String)> {
    Some((env("IRONMSRPC_TEST_USER")?, env("IRONMSRPC_TEST_PASSWORD")?))
}

#[tokio::test]
async fn endpoint_mapper_over_tcp() {
    let Some(server) = server() else { return };
    let port = epm::map_tcp(&server, DRSUAPI).await.expect("ept_map");
    assert!(port > 1024);
    let unknown = SyntaxId::new(Uuid::new(1, 2, 3, [4; 8]), 1, 0);
    assert!(matches!(
        epm::map_tcp(&server, unknown).await,
        Err(Error::EndpointNotFound)
    ));
}

#[cfg(feature = "smb")]
#[tokio::test]
async fn endpoint_mapper_over_named_pipe() {
    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    use ironmsrpc_tokio::smb;

    let client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = Binder::new(BindConfig::new(vec![epm::EPM])).unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, "epmapper", binder)
        .await
        .expect("bind on the pipe");
    let (a, b) = tokio::join!(epm::map_tcp_with(&rpc, DRSUAPI), epm::map_tcp_with(&rpc, DRSUAPI));
    assert_eq!(a.expect("ept_map"), b.expect("ept_map"));
    rpc.close().await.unwrap();
}

/// Concurrent calls on one sealed connection: the requests are protected and sent in order, and the
/// responses are routed by call ID.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_calls_on_one_connection() {
    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let binder = ironmsrpc_tokio::sspi_binder(
        BindConfig::new(vec![epm::EPM]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = RpcClient::connect_tcp(&server, epm::EPM_PORT, binder)
        .await
        .expect("bind");
    let unknown = SyntaxId::new(Uuid::new(1, 2, 3, [4; 8]), 1, 0);
    let (a, b, c, d, e, f) = tokio::join!(
        epm::map_tcp_with(&rpc, DRSUAPI),
        epm::map_tcp_with(&rpc, unknown),
        epm::map_tcp_with(&rpc, DRSUAPI),
        epm::map_tcp_with(&rpc, unknown),
        epm::map_tcp_with(&rpc, DRSUAPI),
        epm::map_tcp_with(&rpc, DRSUAPI),
    );
    let port = a.expect("ept_map");
    for other in [c, e, f] {
        assert_eq!(other.expect("ept_map"), port);
    }
    assert!(matches!(b, Err(Error::EndpointNotFound)));
    assert!(matches!(d, Err(Error::EndpointNotFound)));
    assert_eq!(rpc.association().outstanding_calls(), 0);
    rpc.close().await.unwrap();
}

/// Calls abandoned before their answer (a timeout): Windows keeps the connection open after their orphaned PDUs
/// (negotiated at bind time), the late answers are discarded, and the next calls get theirs. Sealed, so that the
/// sequence numbers must stay in step.
#[tokio::test(flavor = "multi_thread")]
async fn abandoned_calls() {
    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let binder = ironmsrpc_tokio::sspi_binder(
        BindConfig::new(vec![epm::EPM]),
        &Credentials::new(user, password),
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = RpcClient::connect_tcp(&server, epm::EPM_PORT, binder)
        .await
        .expect("bind");
    assert!(
        rpc.association()
            .bind_time_features()
            .contains(ironmsrpc_pdu::BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN)
    );
    let port = epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map");
    for _ in 0..5 {
        assert!(poll_once(epm::map_tcp_with(&rpc, DRSUAPI)).await.is_none());
        assert_eq!(epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map"), port);
    }
    assert_eq!(rpc.association().outstanding_calls(), 0);
    rpc.close().await.unwrap();
}

/// A streaming call (as pipes are sent), sealed: the request sent in small pieces, the response read fragment by
/// fragment; a streaming call dropped halfway leaves the connection usable. The endpoint mapper takes requests of
/// one fragment only (it resets the connection on larger ones, whole or streamed): ironmsrpc-lsa's live test
/// streams a request of many fragments.
#[tokio::test(flavor = "multi_thread")]
async fn streaming_calls() {
    use ironmsrpc_connector::epm::{EptMapRequest, EptMapResponse, OPNUM_EPT_MAP};

    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let mut config = BindConfig::new(vec![epm::EPM]);
    config.auth_level = ironmsrpc_pdu::AuthLevel::PKT_PRIVACY;
    let binder =
        ironmsrpc_tokio::sspi_binder(config, &Credentials::new(user, password), &format!("host/{server}")).unwrap();
    let rpc = RpcClient::connect_tcp(&server, epm::EPM_PORT, binder)
        .await
        .expect("bind");
    let port = epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map");
    let syntax = rpc.context(&epm::EPM).unwrap().syntax;
    let stub = EptMapRequest::tcp(DRSUAPI).to_stub(syntax).unwrap();
    for _ in 0..3 {
        let mut call = rpc.start_call(&epm::EPM, OPNUM_EPT_MAP, None).await.unwrap();
        for piece in stub.chunks(16) {
            call.send(piece).await.unwrap();
        }
        let streamed = call.finish(&[]).unwrap().collect().await.expect("streamed ept_map");
        let response = EptMapResponse::from_stub(syntax, &streamed).unwrap();
        assert!(response.towers.iter().any(|t| t.tcp_port() == Some(port)));

        let mut abandoned = rpc.start_call(&epm::EPM, OPNUM_EPT_MAP, None).await.unwrap();
        abandoned.send(&stub[..20]).await.unwrap();
        drop(abandoned);
        assert_eq!(epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map after"), port);
    }
    assert_eq!(rpc.association().outstanding_calls(), 0);
    rpc.close().await.unwrap();
}

/// Windows checks the verification trailer ([MS-RPCE] 2.2.2.13): a sealed endpoint mapper call whose trailer
/// states another presentation context, or a header signing offer the bind did not carry, fails; the trailer of
/// the right context passes. The client adds none of its own; the test writes them.
#[tokio::test(flavor = "multi_thread")]
async fn windows_checks_the_verification_trailer() {
    use ironmsrpc_connector::epm::{EptMapRequest, EptMapResponse, OPNUM_EPT_MAP};
    use ironmsrpc_pdu::VerificationTrailer;
    use ironmsrpc_pdu::verification::CLIENT_SUPPORT_HEADER_SIGNING;

    let Some(server) = server() else { return };
    let Some(credentials) = user().map(|(user, password)| Credentials::new(user, password)) else {
        return;
    };
    let config = BindConfig {
        verification_trailer: false,
        header_signing: false,
        ..BindConfig::new(vec![epm::EPM])
    };
    let binder = ironmsrpc_tokio::sspi_binder(config, &credentials, &format!("host/{server}")).unwrap();
    let rpc = RpcClient::connect_tcp(&server, epm::EPM_PORT, binder)
        .await
        .expect("bind");
    let context = rpc.context(&epm::EPM).unwrap();
    let call = |trailer: VerificationTrailer| {
        let mut stub = EptMapRequest::tcp(DRSUAPI).to_stub(context.syntax).unwrap();
        trailer.append_to(&mut stub);
        let rpc = &rpc;
        async move { rpc.call(&epm::EPM, OPNUM_EPT_MAP, None, &stub).await }
    };
    let right = VerificationTrailer {
        pcontext: Some((epm::EPM, SyntaxId::from(context.syntax))),
        ..VerificationTrailer::default()
    };
    let response = call(right.clone()).await.expect("the right context");
    assert_eq!(EptMapResponse::from_stub(context.syntax, &response).unwrap().status, 0);

    let other_context = VerificationTrailer {
        pcontext: Some((DRSUAPI, SyntaxId::from(context.syntax))),
        ..VerificationTrailer::default()
    };
    let result = call(other_context).await;
    assert!(
        matches!(result, Err(Error::Fault { .. })),
        "another context: {result:?}"
    );

    let stripped_offer = VerificationTrailer {
        bitmask: Some(CLIENT_SUPPORT_HEADER_SIGNING),
        ..VerificationTrailer::default()
    };
    // Each failure may close the connection: a new one.
    let config = BindConfig {
        verification_trailer: false,
        header_signing: false,
        ..BindConfig::new(vec![epm::EPM])
    };
    let binder = ironmsrpc_tokio::sspi_binder(config, &credentials, &format!("host/{server}")).unwrap();
    let rpc2 = RpcClient::connect_tcp(&server, epm::EPM_PORT, binder)
        .await
        .expect("bind");
    let mut stub = EptMapRequest::tcp(DRSUAPI).to_stub(context.syntax).unwrap();
    stripped_offer.append_to(&mut stub);
    let result = rpc2.call(&epm::EPM, OPNUM_EPT_MAP, None, &stub).await;
    assert!(
        matches!(result, Err(Error::Fault { .. })),
        "stripped header signing offer: {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dcom_activation_and_pinging() {
    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let dcom = DcomClient::new(&server, Credentials::new(user, password)).with_ping_period(Duration::from_millis(500));

    let login = dcom
        .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
        .await
        .expect("activation");
    assert_ne!(login.oid(), 0);
    let unknown = login.query_interface(IID_IUNKNOWN).await.expect("QueryInterface");
    // Concurrent ORPC calls on the exporter connection.
    let (q1, q2, q3) = tokio::join!(
        unknown.query_interface(IID_IUNKNOWN),
        login.query_interface(IID_IUNKNOWN),
        unknown.query_interface(IID_IUNKNOWN),
    );
    for q in [q1, q2, q3] {
        q.expect("concurrent QueryInterface").release().await.expect("release");
    }
    assert_eq!(unknown.oid(), login.oid());
    assert_eq!(unknown.oxid(), login.oxid());

    // A ComplexPing creates the set, then SimplePings keep it.
    tokio::time::timeout(Duration::from_secs(10), async {
        while dcom.pings() < 3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("three pings");

    // An OBJREF of the same object: unmarshaled on the shared connection, and through ResolveOxid2.
    let objref = ironmsrpc_dcom::ObjRef {
        iid: IID_IUNKNOWN,
        kind: ironmsrpc_dcom::ObjRefKind::Standard {
            std: *unknown.std_objref(),
            resolver_address: ironmsrpc_dcom::DualStringArray::default(),
        },
    };
    let shared = login.unmarshal(&objref).await.expect("unmarshal on the connection");
    assert_eq!(shared.ipid(), unknown.ipid());
    let resolved = dcom.unmarshal(&objref).await.expect("unmarshal through ResolveOxid2");
    let again = resolved
        .query_interface(IID_IUNKNOWN)
        .await
        .expect("QueryInterface on a new connection");
    assert_eq!(again.oid(), login.oid());
    again.release().await.expect("release");
    // `shared` and `resolved` use the references of `unknown`: drop them without releasing.
    drop((shared, resolved));

    unknown.release().await.expect("release IUnknown");
    login.release().await.expect("release IWbemLevel1Login");
}

/// `ncacn_http` to the endpoint mapper's port 593: RPC over HTTP v2 (the client in the proxies' part) and v1.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http() {
    use ironmsrpc_tokio::http::{HttpTransport, connect_v1};

    let Some(server) = server() else { return };
    let transport = HttpTransport::direct(&server, 593).await.expect("virtual connection");
    let binder = Binder::new(BindConfig::new(vec![epm::EPM])).unwrap();
    let rpc = RpcClient::bind(transport, binder).await.expect("bind over HTTP v2");
    let (a, b) = tokio::join!(epm::map_tcp_with(&rpc, DRSUAPI), epm::map_tcp_with(&rpc, DRSUAPI));
    assert_eq!(a.expect("ept_map"), b.expect("ept_map"));

    // Authenticated and sealed, with enough calls to need flow control acknowledgments.
    if let Some((user, password)) = user() {
        let transport = HttpTransport::direct(&server, 593).await.expect("virtual connection");
        let binder = ironmsrpc_tokio::sspi_binder(
            BindConfig::new(vec![epm::EPM]),
            &Credentials::new(user, password),
            &format!("host/{server}"),
        )
        .unwrap();
        let rpc = RpcClient::bind(transport, binder)
            .await
            .expect("authenticated bind over HTTP v2");
        for _ in 0..1000 {
            epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map");
        }
        rpc.close().await.unwrap();
    }

    let transport = connect_v1(&server, 593).await.expect("legacy server response");
    let binder = Binder::new(BindConfig::new(vec![epm::EPM])).unwrap();
    let rpc = RpcClient::bind(transport, binder).await.expect("bind over HTTP v1");
    epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map over HTTP v1");
}

/// RPC over HTTP v2 through an RPC proxy (IIS): the proxy authenticates each channel's connection with NTLM or
/// Negotiate over HTTP, then the bind authenticates to the server, sealed. The first virtual connection opens on
/// two given connections; the others, with IN channels of the smallest content length (128 KiB), recycle their
/// IN channel several times.
#[tokio::test(flavor = "multi_thread")]
async fn through_an_rpc_proxy() {
    use ironmsrpc_connector::AuthPackage;
    use std::sync::Arc;

    use ironmsrpc_tokio::http::{HttpTransport, ProxyAuth, ProxyOptions, TcpProxyConnector};

    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let Some(proxy) = env("IRONMSRPC_TEST_RPC_PROXY") else {
        return;
    };
    // Kerberos to the proxy (`HTTP/proxy`) when a KDC is given; the user is then `user@REALM`.
    let kdc = env("IRONMSRPC_TEST_KDC");
    let mut cases = vec![AuthPackage::Ntlm, AuthPackage::Negotiate];
    if kdc.is_some() {
        cases = vec![AuthPackage::Kerberos];
    }
    for (round, package) in cases.into_iter().enumerate() {
        let mut credentials = Credentials::new(user.clone(), password.clone());
        credentials.package = package;
        if let Some(kdc) = &kdc {
            credentials = credentials.with_kdc_url(kdc.clone());
        }
        let mut options = ProxyOptions::new(proxy.clone(), server.clone(), 593);
        options.auth = Some(ProxyAuth::with_credentials(
            credentials.clone(),
            format!("HTTP/{proxy}"),
            ironmsrpc_tokio::default_network_client(),
        ));
        let recycling = round > 0 || kdc.is_some();
        let transport = if recycling {
            options.channel_lifetime = 128 * 1024;
            HttpTransport::connect_proxy(Arc::new(TcpProxyConnector::new(proxy.clone(), 80)), &options).await
        } else {
            let in_channel = tokio::net::TcpStream::connect((proxy.as_str(), 80)).await.unwrap();
            let out_channel = tokio::net::TcpStream::connect((proxy.as_str(), 80)).await.unwrap();
            HttpTransport::through_proxy(in_channel, out_channel, &options).await
        }
        .unwrap_or_else(|e| panic!("virtual connection through the proxy ({package:?}): {e}"));
        let mut config = BindConfig::new(vec![epm::EPM]);
        config.auth_level = ironmsrpc_pdu::AuthLevel::PKT_PRIVACY;
        let binder = ironmsrpc_tokio::sspi_binder(config, &credentials, &format!("host/{server}")).unwrap();
        let rpc = RpcClient::bind(transport, binder)
            .await
            .expect("authenticated bind through the proxy");
        // Enough calls for flow control acknowledgments to the outbound proxy and, with recycling, for several
        // IN channels.
        let port = epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map");
        for i in 0..if recycling { 2000 } else { 300 } {
            let mapped = epm::map_tcp_with(&rpc, DRSUAPI)
                .await
                .unwrap_or_else(|e| panic!("ept_map {i} ({package:?}): {e}"));
            assert_eq!(mapped, port);
        }
        rpc.close().await.unwrap();
    }
}

/// RPC over HTTPS through an RPC proxy (IIS) on `IRONMSRPC_TEST_RPC_PROXY_HTTPS` (its port), trusting the
/// certificate (or CA) in the file `IRONMSRPC_TEST_RPC_PROXY_CA`: the HTTP authentication of each channel is bound to
/// the proxy's certificate, as Extended Protection checks it. With `IRONMSRPC_TEST_RPC_PROXY_EPA_REQUIRED` set (IIS
/// `tokenChecking="Require"`), a client that does not bind its authentication must be refused.
#[tokio::test(flavor = "multi_thread")]
async fn through_an_rpc_proxy_over_https() {
    use ironmsrpc_connector::{AuthPackage, SecurityProvider, SspiProvider};
    use std::sync::Arc;

    use ironmsrpc_tokio::http::{HttpTransport, ProxyAuth, ProxyOptions, TlsProxyConnector};

    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let (Some(proxy), Some(port)) = (env("IRONMSRPC_TEST_RPC_PROXY"), env("IRONMSRPC_TEST_RPC_PROXY_HTTPS")) else {
        return;
    };
    let port: u16 = port.parse().expect("IRONMSRPC_TEST_RPC_PROXY_HTTPS is a port");
    let mut connector = TlsProxyConnector::new(proxy.clone(), port);
    if let Some(ca) = env("IRONMSRPC_TEST_RPC_PROXY_CA") {
        connector = connector.with_ca_certificate(std::fs::read(ca).expect("IRONMSRPC_TEST_RPC_PROXY_CA"), false);
    }
    let connector = Arc::new(connector);
    let required = env("IRONMSRPC_TEST_RPC_PROXY_EPA_REQUIRED").is_some();
    // Kerberos too when a KDC is given (the user is then `user@REALM`).
    let kdc = env("IRONMSRPC_TEST_KDC");
    let mut cases = vec![
        (AuthPackage::Ntlm, true),
        (AuthPackage::Negotiate, true),
        (AuthPackage::Ntlm, false),
    ];
    if kdc.is_some() {
        cases = vec![(AuthPackage::Kerberos, true), (AuthPackage::Negotiate, true)];
    }
    for (package, bound) in cases {
        let mut credentials = Credentials::new(user.clone(), password.clone());
        credentials.package = package;
        if let Some(kdc) = &kdc {
            credentials = credentials.with_kdc_url(kdc.clone());
        }
        let mut options = ProxyOptions::new(proxy.clone(), server.clone(), 593);
        options.channel_lifetime = 128 * 1024;
        options.auth = Some(if bound {
            ProxyAuth::with_credentials(
                credentials.clone(),
                format!("HTTP/{proxy}"),
                ironmsrpc_tokio::default_network_client(),
            )
        } else {
            let (credentials, spn) = (credentials.clone(), format!("HTTP/{proxy}"));
            ProxyAuth::new("NTLM", move || {
                let network = ironmsrpc_tokio::default_network_client();
                let provider = SspiProvider::new(&credentials, spn.clone(), network)?.for_http();
                Ok(Box::new(provider) as Box<dyn SecurityProvider>)
            })
        });
        let transport = HttpTransport::connect_proxy(Arc::clone(&connector) as _, &options).await;
        if !bound && required {
            let Err(error) = transport else {
                panic!("an unbound client admitted despite Extended Protection");
            };
            assert!(error.to_string().contains("refused"), "{error}");
            continue;
        }
        let transport =
            transport.unwrap_or_else(|e| panic!("virtual connection over HTTPS ({package:?}, bound {bound}): {e}"));
        let mut config = BindConfig::new(vec![epm::EPM]);
        config.auth_level = ironmsrpc_pdu::AuthLevel::PKT_PRIVACY;
        let binder = ironmsrpc_tokio::sspi_binder(config, &credentials, &format!("host/{server}")).unwrap();
        let rpc = RpcClient::bind(transport, binder).await.expect("bind over HTTPS");
        // Enough calls to recycle the IN channel, on a connection bound like the first ones.
        let port = epm::map_tcp_with(&rpc, DRSUAPI).await.expect("ept_map");
        for i in 0..1000 {
            let mapped = epm::map_tcp_with(&rpc, DRSUAPI)
                .await
                .unwrap_or_else(|e| panic!("ept_map {i} ({package:?}): {e}"));
            assert_eq!(mapped, port);
        }
        rpc.close().await.unwrap();
    }
}

/// `IActivation::RemoteActivation`, the activation of servers older than COM 5.6, which Windows still serves.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_activation() {
    let Some(server) = server() else { return };
    let Some((user, password)) = user() else { return };
    let dcom = DcomClient::new(&server, Credentials::new(user, password));
    let login = dcom
        .activate_legacy(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
        .await
        .expect("RemoteActivation");
    let unknown = login.query_interface(IID_IUNKNOWN).await.expect("QueryInterface");
    assert_eq!(unknown.oid(), login.oid());
    unknown.release().await.expect("release");
    login.release().await.expect("release");
}

/// Polls `future` once and drops it: `None` if it was not done (the call was sent and then abandoned).
async fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = core::pin::pin!(future);
    core::future::poll_fn(|cx| {
        core::task::Poll::Ready(match future.as_mut().poll(cx) {
            core::task::Poll::Ready(output) => Some(output),
            core::task::Poll::Pending => None,
        })
    })
    .await
}
