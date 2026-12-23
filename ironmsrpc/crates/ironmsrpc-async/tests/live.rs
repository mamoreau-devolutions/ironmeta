//! The browser's path, natively, against a Windows server: the client over a WebSocket through the
//! `/jet/fwd/tcp` stand-in to the endpoint mapper, NTLM, and Kerberos with the KDC reached only through a KDC
//! proxy, asynchronously. Needs `IRONMSRPC_TEST_SERVER`, `IRONMSRPC_TEST_USER` and `IRONMSRPC_TEST_PASSWORD`; the
//! Kerberos part also `IRONMSRPC_TEST_KDC_PROXY` and `IRONMSRPC_TEST_KDC_PROXY_CA`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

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
    level: AuthLevel,
    header_signing: bool,
) {
    let mut config = BindConfig::new(vec![epm::EPM]).with_auth_level(level);
    config.header_signing = header_signing;
    let provider = SspiProvider::new(credentials, spn, Arc::new(KdcClient)).unwrap();
    let binder = Binder::with_security(config, Box::new(provider)).unwrap();
    let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000002?token=live")
        .await
        .unwrap();
    let mut rpc = AsyncRpcClient::bind(socket, binder, network)
        .await
        .unwrap_or_else(|e| panic!("{:?} bind through the gateway: {e}", credentials.package));
    assert_eq!(rpc.association().auth_level(), level);
    assert_eq!(rpc.association().is_header_signed(), header_signing);
    for _ in 0..10 {
        match epm::map_tcp(&mut rpc, epm::EPM).await {
            Ok(_) | Err(Error::EndpointNotFound) => {}
            Err(e) => panic!("{:?} at {level:?}: ept_map: {e}", credentials.package),
        }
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
    through_gateway(gateway, &ntlm, &spn, None, AuthLevel::PKT_PRIVACY, true).await;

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
        // Sealed, then signed only (RFC 4121 MIC tokens), with and without header signing.
        for (level, header_signing) in [
            (AuthLevel::PKT_PRIVACY, true),
            (AuthLevel::PKT_INTEGRITY, true),
            (AuthLevel::PKT_INTEGRITY, false),
        ] {
            through_gateway(gateway, &credentials, &spn, Some(&network), level, header_signing).await;
        }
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

/// RPC over HTTP through an RPC proxy (IIS, `IRONMSRPC_TEST_RPC_PROXY`, port 80): NTLM, then Negotiate, to the
/// proxy on each connection, a sealed bind to the server, and enough calls for flow control acknowledgments both
/// ways.
#[tokio::test(flavor = "multi_thread")]
async fn live_rpc_over_http_through_an_rpc_proxy() {
    use ironmsrpc_async::http::{HttpStream, ProxyAuth, ProxyOptions};

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let Some(proxy) = env("IRONMSRPC_TEST_RPC_PROXY") else {
        return;
    };
    for (scheme, package) in [("NTLM", AuthPackage::Ntlm), ("Negotiate", AuthPackage::Negotiate)] {
        let mut credentials = Credentials::new(user.clone(), password.clone());
        credentials.package = package;
        let proxy_spn = format!("HTTP/{proxy}");
        let proxy_credentials = credentials.clone();
        let auth = ProxyAuth {
            scheme: String::from(scheme),
            make: Box::new(move || {
                let provider =
                    SspiProvider::new(&proxy_credentials, proxy_spn.clone(), Arc::new(KdcClient))?.for_http();
                Ok(Box::new(provider) as Box<dyn ironmsrpc_async::connector::SecurityProvider>)
            }),
            network: None,
        };
        let options = ProxyOptions::new(proxy.clone(), server.clone(), 593);
        let out_channel = tokio::net::TcpStream::connect((proxy.as_str(), 80)).await.unwrap();
        let in_channel = tokio::net::TcpStream::connect((proxy.as_str(), 80)).await.unwrap();
        let stream = HttpStream::through_proxy(
            common::Compat(out_channel),
            common::Compat(in_channel),
            &options,
            Some(&auth),
        )
        .await
        .unwrap_or_else(|e| panic!("virtual connection through the proxy ({scheme}): {e}"));
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![epm::EPM]).with_auth_level(AuthLevel::PKT_PRIVACY);
        let provider = SspiProvider::new(&credentials, format!("host/{server}"), Arc::new(KdcClient)).unwrap();
        let binder = Binder::with_security(config, Box::new(provider)).unwrap();
        let mut rpc = AsyncRpcClient::bind(stream, binder, None)
            .await
            .expect("bind through the proxy");
        for i in 0..1000 {
            match epm::map_tcp(&mut rpc, epm::EPM).await {
                Ok(_) | Err(Error::EndpointNotFound) => {}
                Err(e) => panic!("ept_map {i} through the proxy ({scheme}): {e}"),
            }
        }
        rpc.close().await.unwrap();
    }
}

const CLSID_WBEM_LEVEL1_LOGIN: ironmsrpc_core::Uuid = ironmsrpc_core::Uuid::new(
    0x8BC3_F05E,
    0xD86B,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
const IID_IWBEM_LEVEL1_LOGIN: ironmsrpc_core::Uuid = ironmsrpc_core::Uuid::new(
    0xF309_AD18,
    0xD86A,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);

/// The path of `/jet/jmux` for every port of `server`, on a gateway that does not check the signature of its token.
fn jmux_path(server: &str, session: usize) -> String {
    use base64::Engine as _;
    let encode = |json: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    let id = format!("00000000-0000-0000-0000-{session:012}");
    let claims = format!(
        r#"{{"dst_hst":"tcp://{server}:0","exp":9999999999,"jet_aid":"{id}","jet_ap":"msrpc","jet_rec":"none","jti":"{id}","nbf":0}}"#
    );
    let header = encode(r#"{"alg":"RS256","typ":"JWT","cty":"JMUX"}"#);
    format!("/jet/jmux?token={header}.{}.ZHVtbXk", encode(&claims))
}

/// DCOM as a browser does it: one WebSocket to the gateway's `/jet/jmux`, a channel to the object resolver (135)
/// for the activation and the pings, and one to the port of the object exporter it names. NTLM, then Kerberos
/// through the KDC proxy when it is configured. `IRONMSRPC_TEST_GATEWAY` (`ws://127.0.0.1:7171`) is a Devolutions
/// Gateway to go through, with `disable_token_validation`; without it, a stand-in counts the connections.
#[tokio::test(flavor = "multi_thread")]
async fn live_dcom_over_jmux() {
    use ironmsrpc_async::dcom::{DcomClient, JmuxConnect};
    use ironmsrpc_async::dcom_pdu::{DualStringArray, IID_IUNKNOWN, ObjRef, ObjRefKind};

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    let (jmux_server, stats) = common::jmux_server::start_jmux_server_allowing(Some(server.clone())).await;
    let (stand_in, gateway_stats) = start_gateway(jmux_server, 1400).await;
    let real = env("IRONMSRPC_TEST_GATEWAY").map(|url| {
        let address = url.strip_prefix("ws://").expect("a ws:// URL");
        address.parse().expect("an address and a port")
    });
    let gateway = real.unwrap_or(stand_in);

    let mut packages: Vec<(Credentials, Option<Arc<dyn AsyncNetworkClient>>)> = Vec::new();
    let mut ntlm = Credentials::new(user.clone(), password.clone());
    ntlm.package = AuthPackage::Ntlm;
    packages.push((ntlm, None));
    if let (Some(proxy), Some(ca)) = (env("IRONMSRPC_TEST_KDC_PROXY"), env("IRONMSRPC_TEST_KDC_PROXY_CA")) {
        let ca = std::fs::read(ca).expect("the KDC proxy's CA certificate");
        let network = KdcNetworkClient::new(
            KdcProxyOptions::default()
                .with_exclude_system_roots(true)
                .with_ca_certificate(ca),
        );
        let mut kerberos = Credentials::new(user.clone(), password.clone()).with_kdc_url(proxy);
        kerberos.package = AuthPackage::Kerberos;
        packages.push((kerberos, Some(Arc::new(network))));
    }

    let clients = packages.len();
    for (session, (credentials, network)) in packages.into_iter().enumerate() {
        let package = credentials.package;
        let socket = WsClient::connect(gateway, &jmux_path(&server, session)).await.unwrap();
        let (mux, driver) = ironmsrpc_async::jmux::connect(socket);
        let driver = tokio::spawn(driver);
        let spn = spn.clone();
        let make_binder = Box::new(move |interfaces| {
            let config = BindConfig::new(interfaces)
                .with_ndr64(false)
                .with_auth_level(AuthLevel::PKT_PRIVACY);
            let provider = SspiProvider::new(&credentials, &spn, Arc::new(KdcClient))?;
            Binder::with_security(config, Box::new(provider))
        });
        let connect = JmuxConnect {
            jmux: mux,
            host: server.clone(),
        };
        let dcom = DcomClient::new(connect, make_binder, network);
        let opened = stats.opened.load(std::sync::atomic::Ordering::SeqCst);
        let login = dcom
            .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
            .await
            .unwrap_or_else(|e| panic!("{package:?} activation: {e}"));
        assert_ne!(login.oid(), 0);
        let unknown = login.query_interface(IID_IUNKNOWN).await.expect("QueryInterface");
        assert_eq!((unknown.oid(), unknown.oxid()), (login.oid(), login.oxid()));
        assert_eq!(dcom.live_oids(), 1, "one object, two interfaces");
        // A second activation goes through the same resolver connection; WMI's exporter is the same process.
        let second = dcom
            .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
            .await
            .unwrap_or_else(|e| panic!("{package:?} second activation: {e}"));
        assert_eq!(second.oxid(), login.oxid());
        assert_eq!(dcom.exporter_connections(), 1);
        second.release().await.expect("release the second object");

        // The caller paces the pings: a ComplexPing creates the set, then SimplePings.
        for _ in 0..3 {
            assert!(dcom.ping().await.expect("ping"));
        }

        // The same object from its OBJREF: its exporter is connected, so no ResolveOxid2 and no new connection.
        let objref = ObjRef {
            iid: IID_IUNKNOWN,
            kind: ObjRefKind::Standard {
                std: *unknown.std_objref(),
                resolver_address: DualStringArray::default(),
            },
        };
        let resolved = dcom.unmarshal(&objref).await.expect("unmarshal through ResolveOxid2");
        let again = resolved.query_interface(IID_IUNKNOWN).await.expect("QueryInterface");
        assert_eq!(again.oid(), login.oid());
        again.release().await.expect("release");
        drop(resolved);
        unknown.release().await.expect("release IUnknown");
        login.release().await.expect("release IWbemLevel1Login");
        assert_eq!(dcom.live_oids(), 0);
        // The last ComplexPing takes the OID out of the set; then there is nothing to ping.
        assert!(dcom.ping().await.expect("ping removing the OID"));
        assert!(!dcom.ping().await.unwrap());
        if real.is_none() {
            assert_eq!(
                stats.opened.load(std::sync::atomic::Ordering::SeqCst) - opened,
                2,
                "{package:?}: one resolver channel and one exporter channel for everything"
            );
        }
        driver.abort();
    }
    if real.is_some() {
        return;
    }
    assert_eq!(
        gateway_stats.sessions.load(std::sync::atomic::Ordering::SeqCst),
        clients,
        "one WebSocket per client"
    );
}

/// Opens each port through a policy relay, as a gateway that filters the DCOM traffic of its JMUX channels would:
/// the relay of `ironmsrpc-proxy` between the client's stream and a TCP connection to the server.
struct PolicyConnect {
    server: String,
    policy: ironmsrpc_proxy::Policy,
    denied: Arc<std::sync::atomic::AtomicUsize>,
}

impl ironmsrpc_async::dcom::Connect for PolicyConnect {
    type Stream = common::Compat<tokio::io::DuplexStream>;

    fn connect(&self, port: u16) -> ironmsrpc_async::connector::LocalBoxFuture<'_, std::io::Result<Self::Stream>> {
        Box::pin(async move {
            let server = tokio::net::TcpStream::connect((self.server.as_str(), port)).await?;
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let relay = ironmsrpc_proxy::Relay::new(self.policy.clone());
            let denied = Arc::clone(&self.denied);
            tokio::spawn(async move {
                if let Ok(relay) = ironmsrpc_proxy::relay_streams(gateway, server, relay).await {
                    denied.fetch_add(relay.filter().denied(), std::sync::atomic::Ordering::SeqCst);
                }
            });
            Ok(common::Compat(client))
        })
    }
}

/// A gateway's DCOM policy on live traffic: only `IWbemLevel1Login` may be activated, at packet integrity or
/// above. Signed, the activation's class is visible and checked; sealed, it cannot be, and is denied.
#[tokio::test(flavor = "multi_thread")]
async fn live_dcom_through_a_policy() {
    use ironmsrpc_async::dcom::DcomClient;
    use ironmsrpc_async::dcom_pdu::IID_IUNKNOWN;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    let policy = ironmsrpc_proxy::Policy::new()
        .allow_dcom_runtime()
        .allow_interface(ironmsrpc_pdu::SyntaxId::new(IID_IWBEM_LEVEL1_LOGIN, 0, 0))
        .allow_activation(CLSID_WBEM_LEVEL1_LOGIN)
        .require_auth_level(AuthLevel::PKT_INTEGRITY);
    let client = |level: AuthLevel, denied: &Arc<AtomicUsize>| {
        let mut credentials = Credentials::new(user.clone(), password.clone());
        credentials.package = AuthPackage::Ntlm;
        let spn = spn.clone();
        let make_binder = Box::new(move |interfaces| {
            let config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
            let provider = SspiProvider::new(&credentials, &spn, Arc::new(KdcClient))?;
            Binder::with_security(config, Box::new(provider))
        });
        let connect = PolicyConnect {
            server: server.clone(),
            policy: policy.clone(),
            denied: Arc::clone(denied),
        };
        DcomClient::new(connect, make_binder, None)
    };

    let denied = Arc::new(AtomicUsize::new(0));
    let dcom = client(AuthLevel::PKT_INTEGRITY, &denied);
    let login = dcom
        .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
        .await
        .expect("an allowed class, signed");
    let unknown = login
        .query_interface(IID_IUNKNOWN)
        .await
        .expect("IRemUnknown2 is allowed");
    assert!(dcom.ping().await.expect("IObjectExporter is allowed"));
    unknown.release().await.unwrap();
    login.release().await.unwrap();
    // Another class: the policy denies it, and the server never sees the activation.
    let other = ironmsrpc_core::Uuid::new(0x4590_F811, 0x1D3A, 0x11D0, [0x89, 0x1F, 0, 0xAA, 0, 0x4B, 0x2E, 0x24]);
    match dcom.activate(other, IID_IUNKNOWN).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, ironmsrpc_pdu::status::ERROR_ACCESS_DENIED),
        other => panic!("WbemLocator activation: {other:?}"),
    }

    // Sealed: the class is not visible, so even IWbemLevel1Login is denied.
    let sealed = client(AuthLevel::PKT_PRIVACY, &denied);
    assert!(
        sealed
            .activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
            .await
            .is_err()
    );
    // Below packet integrity, the bind itself is refused.
    let weak = client(AuthLevel::CONNECT, &denied);
    assert!(
        weak.activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN)
            .await
            .is_err()
    );
    drop((dcom, sealed, weak));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        denied.load(Ordering::SeqCst) >= 3,
        "denials: {}",
        denied.load(Ordering::SeqCst)
    );
}

/// Named pipes as a browser would use them: SMB over the `/jet/fwd/tcp` stand-in to port 445, the SMB session
/// with NTLM and then Kerberos through the KDC proxy, and `NetrRemoteTOD` on the `srvsvc` pipe, with and without
/// RPC security.
#[cfg(feature = "smb")]
#[tokio::test(flavor = "multi_thread")]
async fn live_named_pipe_through_a_gateway() {
    use ironmsrpc_async::np::{self, smb};

    const SRVSVC: ironmsrpc_pdu::SyntaxId = ironmsrpc_pdu::SyntaxId::new(
        ironmsrpc_core::Uuid::new(
            0x4B32_4FC8,
            0x1670,
            0x01D3,
            [0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88],
        ),
        3,
        0,
    );
    const OPNUM_REMOTE_TOD: u16 = 28;

    let Some(server) = env("IRONMSRPC_TEST_SERVER") else {
        return;
    };
    let (Some(user), Some(password)) = (env("IRONMSRPC_TEST_USER"), env("IRONMSRPC_TEST_PASSWORD")) else {
        return;
    };
    let target = tokio::net::lookup_host((server.as_str(), 445))
        .await
        .unwrap()
        .find(std::net::SocketAddr::is_ipv4)
        .expect("the server resolves");
    let (gateway, _) = start_gateway(target, 1400).await;

    let mut variants: Vec<(Credentials, Option<Arc<dyn AsyncNetworkClient>>)> = Vec::new();
    let mut ntlm = Credentials::new(user.clone(), password.clone());
    ntlm.package = AuthPackage::Ntlm;
    variants.push((ntlm, None));
    if let (Some(proxy), Some(ca)) = (env("IRONMSRPC_TEST_KDC_PROXY"), env("IRONMSRPC_TEST_KDC_PROXY_CA")) {
        let ca = std::fs::read(ca).expect("the KDC proxy's CA certificate");
        let network = KdcNetworkClient::new(
            KdcProxyOptions::default()
                .with_exclude_system_roots(true)
                .with_ca_certificate(ca),
        );
        let mut kerberos = Credentials::new(user.clone(), password.clone()).with_kdc_url(proxy);
        kerberos.package = AuthPackage::Kerberos;
        variants.push((kerberos, Some(Arc::new(network))));
    }

    for (credentials, network) in variants {
        let package = credentials.package;
        let socket = WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000445?token=live")
            .await
            .unwrap();
        let (client, driver) = smb::Client::connect(socket, &server, smb::ClientConfig::default())
            .await
            .unwrap_or_else(|e| panic!("{package:?} SMB negotiate: {e}"));
        let driver = tokio::spawn(driver);
        let ipc = np::connect_ipc(&client, &credentials, network.as_deref())
            .await
            .unwrap_or_else(|e| panic!("{package:?} SMB session: {e}"));

        // NetrRemoteTOD(ServerName = NULL): a pointer to TIME_OF_DAY_INFO (12 values), then the status.
        let tod = |stub: Vec<u8>| {
            assert_eq!(stub.len(), 4 + 48 + 4, "{package:?} NetrRemoteTOD response");
            assert_eq!(stub[52..], [0, 0, 0, 0], "NERR_Success");
            u32::from_le_bytes(stub[4..8].try_into().unwrap())
        };
        let binder = Binder::new(BindConfig::new(vec![SRVSVC]).with_ndr64(false)).unwrap();
        let mut rpc = np::bind_pipe(&ipc, "srvsvc", binder, None)
            .await
            .expect("srvsvc over the pipe");
        let elapsed = tod(rpc.call(&SRVSVC, OPNUM_REMOTE_TOD, None, &[0; 4]).await.unwrap());
        assert!(elapsed > 1_700_000_000, "the server's clock: {elapsed}");
        // A request of several fragments, which go to the pipe together: the server reads them all, whatever it makes
        // of the bytes after the parameters, and answers the next call.
        let long = rpc.call(&SRVSVC, OPNUM_REMOTE_TOD, None, &[0; 20_000]).await;
        assert!(
            matches!(long, Ok(_) | Err(Error::Fault { .. })),
            "{package:?}: {long:?}"
        );
        tod(rpc.call(&SRVSVC, OPNUM_REMOTE_TOD, None, &[0; 4]).await.unwrap());
        rpc.close().await.unwrap();

        // RPC security on top of the SMB session's: srvsvc registers none (a bind_nak with reason 8,
        // authentication type not recognized), lsass does. LsarClose on a null handle, sealed both ways.
        const LSARPC: ironmsrpc_pdu::SyntaxId = ironmsrpc_pdu::SyntaxId::new(
            ironmsrpc_core::Uuid::new(
                0x1234_5778,
                0x1234,
                0xABCD,
                [0xEF, 0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB],
            ),
            0,
            0,
        );
        let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
        let provider = SspiProvider::new(&credentials, &spn, Arc::new(KdcClient)).unwrap();
        let config = BindConfig::new(vec![LSARPC])
            .with_ndr64(false)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = Binder::with_security(config, Box::new(provider)).unwrap();
        let mut rpc = np::bind_pipe(&ipc, "lsarpc", binder, network.as_deref())
            .await
            .unwrap_or_else(|e| panic!("{package:?} authenticated bind over the pipe: {e}"));
        assert_eq!(rpc.association().auth_level(), AuthLevel::PKT_PRIVACY);
        match rpc.call(&LSARPC, 0, None, &[0; 20]).await {
            // The handle back, then STATUS_INVALID_HANDLE; or a fault for the null context handle.
            Ok(stub) => assert_eq!(stub.len(), 24, "{package:?} LsarClose response"),
            Err(Error::Fault { .. }) => {}
            Err(e) => panic!("{package:?} LsarClose: {e}"),
        }
        rpc.close().await.unwrap();
        driver.abort();
    }
}
