//! The WebAssembly build in Node.js (its WebSocket and fetch are the browser's), against the test server behind
//! ironmsrpc-async's gateway stand-ins. Start them, put their variables in the environment, then run:
//!
//! ```sh
//! cargo run -p ironmsrpc-async --example gateway_standin   # prints IRONMSRPC_WEB_TEST_* lines
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironmsrpc-web --target wasm32-unknown-unknown
//! ```
//!
//! Without the variables the tests return at once. The Kerberos test also needs the stand-in to hold a service key
//! (`IRONMSRPC_TEST_SERVICE_*`, see the example), and in Node.js `IRONMSRPC_TEST_KDC_PROXY`, `IRONMSRPC_TEST_USER`,
//! `IRONMSRPC_TEST_PASSWORD`, `IRONMSRPC_TEST_SERVICE_SPN`, with the KDC proxy's root in `NODE_EXTRA_CA_CERTS`
//! (PEM) since `fetch` checks its certificate as a browser would.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use ironmsrpc_web::{ConnectOptions, DcomSession, JmuxConnection, RpcProxyOptions, RpcSession, SmbConnection};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

const ECHO: &str = "12345678-9abc-def0-0102-030405060708:1.0";
const EPM: &str = "e1af8308-5d1f-11c9-91a4-08002b14a0fa:3.0";
const DRSUAPI: &str = "e3514235-4b06-11d1-ab04-00c04fc2dcd2:4.0";

/// Node.js 22 has no global `CloseEvent`, which gloo-net's WebSocket dispatches when it is dropped so that its
/// close listener goes away before its closure is freed; without it, the socket's real close event later calls
/// the freed closure and Node.js exits. Browsers have it.
fn close_event_shim() {
    let shim = js_sys::Function::new_no_args(
        "if (typeof globalThis.CloseEvent === 'undefined') { \
           globalThis.CloseEvent = class CloseEvent extends Event { \
             constructor(type, init = {}) { super(type, init); \
               this.code = init.code ?? 0; this.reason = init.reason ?? ''; this.wasClean = init.wasClean ?? false; } \
           }; \
         }",
    );
    shim.call0(&JsValue::UNDEFINED).unwrap();
}

/// `process.env[name]`, in Node.js.
fn env(name: &str) -> Option<String> {
    close_event_shim();
    let global = js_sys::global();
    let process = js_sys::Reflect::get(&global, &JsValue::from_str("process")).ok()?;
    let env = js_sys::Reflect::get(&process, &JsValue::from_str("env")).ok()?;
    js_sys::Reflect::get(&env, &JsValue::from_str(name)).ok()?.as_string()
}

fn ntlm(interface: &str) -> ConnectOptions {
    ConnectOptions::new()
        .add_interface(interface.to_owned())
        .credentials("alice".to_owned(), "Passw0rd!".to_owned())
        .domain("EXAMPLE".to_owned())
        .package("ntlm".to_owned())
        .spn("host/testserver".to_owned())
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// `/jet/fwd/tcp`: one WebSocket, one association, NTLM packet privacy, a call bigger than a fragment.
#[wasm_bindgen_test]
async fn through_jet_fwd_tcp() {
    let Some(url) = env("IRONMSRPC_WEB_TEST_FWD") else {
        return;
    };
    let mut session = RpcSession::connect(url, ntlm(ECHO)).await.expect("bind");
    assert_eq!(session.auth_level().unwrap(), 6);
    let big = pattern(100_000);
    assert_eq!(session.call(ECHO.to_owned(), 0, big.clone()).await.unwrap(), big);
    assert!(session.call(ECHO.to_owned(), 9, Vec::new()).await.is_err(), "a fault");
    session.close().await.unwrap();
}

/// `/jet/jmux`: the endpoint mapper, then the port it names, then RPC over HTTP, all on one WebSocket.
#[wasm_bindgen_test]
async fn through_jet_jmux() {
    let (Some(url), Some(server), Some(http)) = (
        env("IRONMSRPC_WEB_TEST_JMUX"),
        env("IRONMSRPC_WEB_TEST_SERVER"),
        env("IRONMSRPC_WEB_TEST_HTTP"),
    ) else {
        return;
    };
    let jmux = JmuxConnection::connect(url).expect("WebSocket");
    let anonymous = ConnectOptions::new().add_interface(EPM.to_owned());
    let mut mapper = RpcSession::connect_channel(&jmux, server.clone(), anonymous)
        .await
        .expect("endpoint mapper");
    let port = mapper.map_tcp_port(ECHO.to_owned()).await.expect("ept_map");
    assert_eq!(server.rsplit(':').next().unwrap(), port.to_string());
    let mut rpc = RpcSession::connect_channel(&jmux, format!("tcp://127.0.0.1:{port}"), ntlm(ECHO))
        .await
        .expect("bind on the mapped port");
    let big = pattern(300_000);
    assert_eq!(rpc.call(ECHO.to_owned(), 0, big.clone()).await.unwrap(), big);
    rpc.close().await.unwrap();
    mapper.close().await.unwrap();

    let mut http = RpcSession::connect_http(&jmux, http, ntlm(ECHO))
        .await
        .expect("RPC over HTTP");
    let big = pattern(200_000);
    assert_eq!(http.call(ECHO.to_owned(), 0, big.clone()).await.unwrap(), big);
    http.close().await.unwrap();
}

/// Kerberos in WebAssembly: sspi's generator suspends at each KDC request, which `fetch` sends to the KDC proxy;
/// the ticket is for the stand-in server's service. Raw Kerberos and SPNEGO.
#[wasm_bindgen_test]
async fn kerberos_through_a_kdc_proxy() {
    let (Some(url), Some(kdc_proxy), Some(user), Some(password), Some(spn)) = (
        env("IRONMSRPC_WEB_TEST_FWD"),
        env("IRONMSRPC_TEST_KDC_PROXY"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
        env("IRONMSRPC_TEST_SERVICE_SPN"),
    ) else {
        return;
    };
    for package in ["kerberos", "negotiate"] {
        let options = ConnectOptions::new()
            .add_interface(ECHO.to_owned())
            .credentials(user.clone(), password.clone())
            .package(package.to_owned())
            .kdc_proxy_url(kdc_proxy.clone())
            .spn(spn.clone());
        let mut session = RpcSession::connect(url.clone(), options)
            .await
            .unwrap_or_else(|e| panic!("{package} bind: {e:?}"));
        let whoami = session.call(ECHO.to_owned(), 1, Vec::new()).await.unwrap();
        let whoami = String::from_utf8(whoami).unwrap();
        assert!(whoami.contains('@'), "{package}: a Kerberos principal, not {whoami:?}");
        let big = pattern(50_000);
        assert_eq!(session.call(ECHO.to_owned(), 0, big.clone()).await.unwrap(), big);
        session.close().await.unwrap();
    }
}

/// RPC over HTTP through the stand-in's RPC proxy, over two channels of one JMUX WebSocket: NTLM to the proxy on
/// each, then a sealed NTLM bind, with enough data for flow control both ways; and a wrong password, refused.
#[wasm_bindgen_test]
async fn rpc_over_http_through_a_proxy() {
    let (Some(url), Some(proxy)) = (env("IRONMSRPC_WEB_TEST_JMUX"), env("IRONMSRPC_WEB_TEST_RPC_PROXY")) else {
        return;
    };
    let jmux = JmuxConnection::connect(url).expect("WebSocket");
    let through = || RpcProxyOptions::new("proxy.example.com".to_owned(), "server.example.com".to_owned(), 593);
    let mut rpc = RpcSession::connect_http_proxy(&jmux, proxy.clone(), through(), ntlm(ECHO))
        .await
        .expect("RPC over HTTP through the proxy");
    let big = pattern(300_000);
    assert_eq!(rpc.call(ECHO.to_owned(), 0, big.clone()).await.unwrap(), big);
    rpc.close().await.unwrap();

    let wrong = ntlm(ECHO).credentials("alice".to_owned(), "wrong".to_owned());
    assert!(
        RpcSession::connect_http_proxy(&jmux, proxy, through(), wrong)
            .await
            .is_err()
    );
}

/// RPC over HTTP through a real RPC proxy (IIS, `IRONMSRPC_TEST_RPC_PROXY`, port 80, which the stand-in's JMUX then
/// allows) to the endpoint mapper of `IRONMSRPC_TEST_SERVER`: Kerberos to the proxy (`HTTP/proxy`) and to the
/// server, its tickets fetched from the KDC proxy (`IRONMSRPC_TEST_KDC_PROXY`; the user as `user@REALM`).
#[wasm_bindgen_test]
async fn kerberos_to_an_rpc_proxy_through_a_kdc_proxy() {
    let (Some(url), Some(rpc_proxy), Some(server), Some(kdc_proxy), Some(user), Some(password)) = (
        env("IRONMSRPC_WEB_TEST_JMUX"),
        env("IRONMSRPC_TEST_RPC_PROXY"),
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_KDC_PROXY"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let jmux = JmuxConnection::connect(url).expect("WebSocket");
    for package in ["kerberos", "negotiate"] {
        let options = ConnectOptions::new()
            .add_interface(EPM.to_owned())
            .credentials(user.clone(), password.clone())
            .package(package.to_owned())
            .kdc_proxy_url(kdc_proxy.clone())
            .spn(format!("host/{server}"));
        let proxy = RpcProxyOptions::new(rpc_proxy.clone(), server.clone(), 593);
        let mut rpc = RpcSession::connect_http_proxy(&jmux, format!("tcp://{rpc_proxy}:80"), proxy, options)
            .await
            .unwrap_or_else(|e| panic!("{package} through the RPC proxy: {e:?}"));
        assert_eq!(rpc.auth_level().unwrap(), 6);
        // drsuapi, which a domain controller registers on TCP.
        let port = rpc.map_tcp_port(DRSUAPI.to_owned()).await.expect("ept_map");
        for _ in 0..200 {
            assert_eq!(rpc.map_tcp_port(DRSUAPI.to_owned()).await.expect("ept_map"), port);
        }
        rpc.close().await.unwrap();
    }
}

/// Kerberos and SPNEGO at packet integrity (signed, not sealed: RFC 4121 MIC tokens) from WebAssembly, over a JMUX
/// channel to the endpoint mapper of `IRONMSRPC_TEST_SERVER`, the tickets fetched from the KDC proxy; with and
/// without header signing, which Windows accepts as offered.
#[wasm_bindgen_test]
async fn kerberos_integrity_over_jmux() {
    let (Some(url), Some(server), Some(kdc_proxy), Some(user), Some(password)) = (
        env("IRONMSRPC_WEB_TEST_JMUX"),
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_KDC_PROXY"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let jmux = JmuxConnection::connect(url).expect("WebSocket");
    for package in ["kerberos", "negotiate"] {
        for header_signing in [true, false] {
            let what = format!("{package}, header signing {header_signing}");
            let options = ConnectOptions::new()
                .add_interface(EPM.to_owned())
                .credentials(user.clone(), password.clone())
                .package(package.to_owned())
                .kdc_proxy_url(kdc_proxy.clone())
                .spn(format!("host/{server}"))
                .auth_level(5)
                .header_signing(header_signing);
            let mut rpc = RpcSession::connect_channel(&jmux, format!("tcp://{server}:135"), options)
                .await
                .unwrap_or_else(|e| panic!("{what}: bind: {e:?}"));
            assert_eq!(rpc.auth_level().unwrap(), 5, "{what}");
            assert_eq!(rpc.is_header_signed().unwrap(), header_signing, "{what}");
            let port = rpc.map_tcp_port(DRSUAPI.to_owned()).await.expect("ept_map");
            for _ in 0..20 {
                assert_eq!(rpc.map_tcp_port(DRSUAPI.to_owned()).await.unwrap(), port, "{what}");
            }
            rpc.close().await.unwrap();
        }
    }
}

const CLSID_WBEM_LEVEL1_LOGIN: &str = "8bc3f05e-d86b-11d0-a075-00c04fb68820";
const IID_IWBEM_LEVEL1_LOGIN: &str = "f309ad18-d86a-11d0-a075-00c04fb68820";
const IID_IUNKNOWN: &str = "00000000-0000-0000-c000-000000000046";

/// DCOM against a real server (`IRONMSRPC_TEST_SERVER`, which the stand-in's JMUX then allows): activation of
/// `IWbemLevel1Login`, an ORPC call, `QueryInterface`, pings and release, all over one JMUX WebSocket. NTLM, and
/// Kerberos through the KDC proxy when `IRONMSRPC_TEST_KDC_PROXY` is set.
#[wasm_bindgen_test]
async fn dcom_over_jmux() {
    let (Some(url), Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_WEB_TEST_JMUX"),
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let spn = env("IRONMSRPC_TEST_SPN").unwrap_or_else(|| format!("host/{server}"));
    let mut variants = vec![("ntlm", None)];
    if let Some(proxy) = env("IRONMSRPC_TEST_KDC_PROXY") {
        variants.push(("kerberos", Some(proxy)));
    }
    for (package, proxy) in variants {
        let mut options = ConnectOptions::new()
            .credentials(user.clone(), password.clone())
            .package(package.to_owned())
            .spn(spn.clone());
        if let Some(proxy) = proxy {
            options = options.kdc_proxy_url(proxy);
        }
        let jmux = JmuxConnection::connect(url.clone()).expect("WebSocket");
        let dcom = DcomSession::connect(&jmux, server.clone(), options).expect("options");
        let mut login = dcom
            .activate(CLSID_WBEM_LEVEL1_LOGIN.to_owned(), IID_IWBEM_LEVEL1_LOGIN.to_owned())
            .await
            .unwrap_or_else(|e| panic!("{package} activation: {e:?}"));
        // IWbemLevel1Login::EstablishPosition(wszLocaleList = NULL, dwNumLocales = 0, [out] reserved).
        let results = login.call_orpc(3, vec![0; 8]).await.expect("EstablishPosition");
        assert_eq!(results.len(), 8, "reserved, then the HRESULT");
        assert_eq!(results[4..], [0, 0, 0, 0], "S_OK");
        let mut unknown = login
            .query_interface(IID_IUNKNOWN.to_owned())
            .await
            .expect("QueryInterface");
        assert_eq!(unknown.oid().unwrap(), login.oid().unwrap());
        assert_eq!(dcom.live_objects(), 1);
        assert!(dcom.ping().await.expect("ComplexPing"));
        assert!(dcom.ping().await.expect("SimplePing"));
        unknown.release().await.expect("release");
        login.release().await.expect("release");
        assert!(login.oid().is_err(), "released");
        assert!(dcom.ping().await.expect("the last ComplexPing"));
        assert!(!dcom.ping().await.unwrap());
    }
}

/// DCOM against the stand-in's DCOM test server (`IRONMSRPC_WEB_TEST_DCOM`, a name its JMUX routes to it), with
/// NTLM: activation, `callOrpc`, `QueryInterface`, pings and release, without a Windows server.
#[wasm_bindgen_test]
async fn dcom_against_the_test_server() {
    let (Some(url), Some(host)) = (env("IRONMSRPC_WEB_TEST_JMUX"), env("IRONMSRPC_WEB_TEST_DCOM")) else {
        return;
    };
    // The interface of ntlm() is not used: DCOM binds its own.
    let options = ntlm(IID_IUNKNOWN);
    let jmux = JmuxConnection::connect(url).expect("WebSocket");
    let dcom = DcomSession::connect(&jmux, host, options).expect("options");
    let mut adder = dcom
        .activate(
            "add00001-0000-0000-c000-000000000046".to_owned(),
            "add00002-0000-0000-c000-000000000046".to_owned(),
        )
        .await
        .expect("activation");
    let mut params = 40u32.to_le_bytes().to_vec();
    params.extend_from_slice(&2u32.to_le_bytes());
    let results = adder.call_orpc(3, params).await.expect("Add");
    assert_eq!(results, [42, 0, 0, 0, 0, 0, 0, 0], "the sum, then S_OK");
    let mut unknown = adder
        .query_interface(IID_IUNKNOWN.to_owned())
        .await
        .expect("QueryInterface");
    assert_eq!(unknown.oid().unwrap(), adder.oid().unwrap());
    assert!(dcom.ping().await.expect("ComplexPing"));
    assert!(dcom.ping().await.expect("SimplePing"));
    unknown.release().await.unwrap();
    adder.release().await.unwrap();
    assert_eq!(dcom.live_objects(), 0);
}

async fn check_pipe(smb: &SmbConnection) {
    // No RPC security: the SMB session authenticated the client.
    let mut rpc = RpcSession::connect_pipe(smb, "echorpc".to_owned(), ntlm(ECHO).auth_level(1))
        .await
        .expect("bind over the pipe");
    assert_eq!(rpc.auth_level().unwrap(), 1);
    for len in [0, 100, 70_000] {
        let stub = pattern(len);
        assert_eq!(
            rpc.call(ECHO.to_owned(), 0, stub.clone()).await.unwrap(),
            stub,
            "{len} bytes"
        );
    }
    rpc.close().await.unwrap();
    // NTLM at packet privacy on a second open of the pipe.
    let mut rpc = RpcSession::connect_pipe(smb, "echorpc".to_owned(), ntlm(ECHO))
        .await
        .expect("authenticated bind over the pipe");
    assert_eq!(rpc.auth_level().unwrap(), 6);
    let whoami = rpc.call(ECHO.to_owned(), 1, Vec::new()).await.unwrap();
    assert_eq!(String::from_utf8(whoami).unwrap(), "EXAMPLE\\alice");
    rpc.close().await.unwrap();
}

/// Named pipes from the browser: SMB to the stand-in's SMB server (`IRONMSRPC_WEB_TEST_SMB_FWD` over
/// `/jet/fwd/tcp`, `IRONMSRPC_WEB_TEST_SMB` through JMUX), its pipe `echorpc` served by ironmsrpc-server.
#[wasm_bindgen_test]
async fn named_pipe_against_the_test_server() {
    let (Some(fwd), Some(jmux_url), Some(destination)) = (
        env("IRONMSRPC_WEB_TEST_SMB_FWD"),
        env("IRONMSRPC_WEB_TEST_JMUX"),
        env("IRONMSRPC_WEB_TEST_SMB"),
    ) else {
        return;
    };
    let smb = SmbConnection::connect(fwd, "localhost".to_owned(), ntlm(ECHO))
        .await
        .expect("SMB over /jet/fwd/tcp");
    check_pipe(&smb).await;
    let missing = RpcSession::connect_pipe(&smb, "missing".to_owned(), ntlm(ECHO).auth_level(1)).await;
    assert!(missing.is_err(), "a pipe the server does not have");

    let jmux = JmuxConnection::connect(jmux_url).expect("WebSocket");
    let smb = SmbConnection::connect_channel(&jmux, destination, "localhost".to_owned(), ntlm(ECHO))
        .await
        .expect("SMB through JMUX");
    check_pipe(&smb).await;
}

/// Named pipes to a real server (`IRONMSRPC_TEST_SERVER`, port 445 through the stand-in's JMUX): `NetrRemoteTOD`
/// on `srvsvc` with the SMB session's security only, with NTLM and with Kerberos through the KDC proxy.
#[wasm_bindgen_test]
async fn named_pipe_over_jmux() {
    let (Some(url), Some(server), Some(user), Some(password)) = (
        env("IRONMSRPC_WEB_TEST_JMUX"),
        env("IRONMSRPC_TEST_SERVER"),
        env("IRONMSRPC_TEST_USER"),
        env("IRONMSRPC_TEST_PASSWORD"),
    ) else {
        return;
    };
    let mut variants = vec![("ntlm", None)];
    if let Some(proxy) = env("IRONMSRPC_TEST_KDC_PROXY") {
        variants.push(("kerberos", Some(proxy)));
    }
    for (package, proxy) in variants {
        let mut options = ConnectOptions::new()
            .add_interface("4b324fc8-1670-01d3-1278-5a47bf6ee188:3.0".to_owned())
            .credentials(user.clone(), password.clone())
            .package(package.to_owned())
            .auth_level(1);
        if let Some(proxy) = proxy {
            options = options.kdc_proxy_url(proxy);
        }
        let jmux = JmuxConnection::connect(url.clone()).expect("WebSocket");
        let smb = SmbConnection::connect_channel(&jmux, format!("tcp://{server}:445"), server.clone(), options.clone())
            .await
            .unwrap_or_else(|e| panic!("{package} SMB session: {e:?}"));
        let mut rpc = RpcSession::connect_pipe(&smb, "srvsvc".to_owned(), options)
            .await
            .unwrap_or_else(|e| panic!("{package} srvsvc: {e:?}"));
        // NetrRemoteTOD(ServerName = NULL): a pointer to TIME_OF_DAY_INFO, then NERR_Success.
        let tod = rpc
            .call("4b324fc8-1670-01d3-1278-5a47bf6ee188:3.0".to_owned(), 28, vec![0; 4])
            .await
            .expect("NetrRemoteTOD");
        assert_eq!(tod.len(), 56);
        assert_eq!(tod[52..], [0, 0, 0, 0]);
        rpc.close().await.unwrap();
    }
}
