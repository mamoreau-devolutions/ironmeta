//! The WebAssembly build in Node.js (its WebSocket and fetch are the browser's), against the test server behind
//! ironmsrpc-async's gateway stand-ins. Start them, put their variables in the environment, then run:
//!
//! ```sh
//! cargo run -p ironmsrpc-async --example gateway_standin   # prints IRONMSRPC_WEB_TEST_* lines
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironmsrpc-web --target wasm32-unknown-unknown
//! ```
//!
//! Without the variables the tests return at once.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironmsrpc_web::{ConnectOptions, JmuxConnection, RpcSession};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

const ECHO: &str = "12345678-9abc-def0-0102-030405060708:1.0";
const EPM: &str = "e1af8308-5d1f-11c9-91a4-08002b14a0fa:3.0";

/// `process.env[name]`, in Node.js.
fn env(name: &str) -> Option<String> {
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
