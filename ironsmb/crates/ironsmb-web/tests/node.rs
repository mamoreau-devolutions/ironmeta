//! The WebAssembly build in Node.js (its WebSocket and fetch are the browser's), against the test server behind
//! ironsmb-async's `/jet/fwd/tcp` stand-in. Start it, put its variables in the environment, then run:
//!
//! ```sh
//! cargo run -p ironsmb-async --example gateway_standin   # prints IRONSMB_WEB_TEST_* lines
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironsmb-web --target wasm32-unknown-unknown
//! ```
//!
//! Without the variables the tests return at once. With `IRONSMB_TEST_SERVER` given to the stand-in, its
//! `IRONSMB_WEB_TEST_LIVE_FWD`, and `IRONSMB_TEST_USER`, `IRONSMB_TEST_PASSWORD`, `IRONSMB_TEST_SHARE`,
//! `IRONSMB_TEST_KDC_PROXY` and `IRONSMB_TEST_SPN` in Node.js, a live test authenticates with Kerberos through the
//! KDC proxy (its root in `NODE_EXTRA_CA_CERTS`, PEM, when it is not publicly trusted).

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use ironsmb_web::{ConnectOptions, SmbSession};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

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
    js_sys::Reflect::get(&env, &JsValue::from_str(name))
        .ok()?
        .as_string()
        .filter(|v| !v.is_empty())
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// NTLM over `/jet/fwd/tcp`: files, directories and a named pipe.
#[wasm_bindgen_test]
async fn files_and_pipes_through_jet_fwd_tcp() {
    let Some(url) = env("IRONSMB_WEB_TEST_FWD") else {
        return;
    };
    let options = ConnectOptions::new()
        .server_name("localhost".to_owned())
        .credentials("alice".to_owned(), "Wonderland-2026".to_owned())
        .package("ntlm".to_owned());
    let mut session = SmbSession::connect(url, options).await.expect("connect");
    assert_eq!(session.dialect().unwrap(), "3.1.1");
    let tree = session.tree_connect("data".to_owned()).await.expect("tree connect");

    tree.create_directory("web/nested".to_owned(), true).await.unwrap();
    let big = pattern(3 * 1024 * 1024 + 17);
    tree.write_file("web/nested/big.bin".to_owned(), big.clone())
        .await
        .unwrap();
    assert_eq!(tree.read_file("web/nested/big.bin".to_owned()).await.unwrap(), big);
    let entries = tree.list_directory("web/nested".to_owned()).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name(), "big.bin");
    assert!((entries[0].size() - big.len() as f64).abs() < 0.5);
    assert!(!entries[0].is_directory());
    assert!(entries[0].last_write_time() > 1.6e12, "a date after 2020");

    let mut file = tree.open("web/small.txt".to_owned(), true, true).await.unwrap();
    file.write_at(0.0, b"hello, wasm".to_vec()).await.unwrap();
    assert_eq!(file.read_at(7.0, 100).await.unwrap(), b"wasm");
    assert!((file.size().await.unwrap() - 11.0).abs() < 0.5);
    file.close().await.unwrap();
    tree.rename("web/small.txt".to_owned(), "web/renamed.txt".to_owned(), false)
        .await
        .unwrap();
    assert!(tree.exists("web/renamed.txt".to_owned()).await.unwrap());
    assert!(tree.stat("web/nested".to_owned()).await.unwrap().is_directory());
    tree.remove_file("web/renamed.txt".to_owned()).await.unwrap();
    let (from, to) = ("web/nested/big.bin".to_owned(), "web/copy.bin".to_owned());
    tree.copy_file(from.clone(), to.clone(), false, None).await.unwrap();
    assert_eq!(tree.read_file(to.clone()).await.unwrap(), big);
    let stop = js_sys::Function::new_with_args("bytes", "return false");
    assert!(tree.copy_file(from, to.clone(), true, Some(stop)).await.is_err());
    assert!(!tree.exists(to).await.unwrap());
    tree.remove_file("web/nested/big.bin".to_owned()).await.unwrap();
    tree.remove_directory("web/nested".to_owned()).await.unwrap();
    assert!(tree.read_file("web/nested/big.bin".to_owned()).await.is_err());

    let ipc = session.tree_connect("IPC$".to_owned()).await.expect("IPC$");
    let mut pipe = ipc.open_pipe("echo".to_owned()).await.expect("echo pipe");
    let message = pattern(100_000);
    assert_eq!(pipe.transact(message.clone()).await.unwrap(), message);
    pipe.close().await.unwrap();
    ipc.disconnect().await.unwrap();
    tree.disconnect().await.unwrap();
    session.close().await.unwrap();
}

/// A wrong password fails the session setup.
#[wasm_bindgen_test]
async fn wrong_password() {
    let Some(url) = env("IRONSMB_WEB_TEST_FWD") else {
        return;
    };
    let options = ConnectOptions::new()
        .credentials("alice".to_owned(), "nope".to_owned())
        .package("ntlm".to_owned());
    assert!(SmbSession::connect(url, options).await.is_err());
    // Kerberos without a KDC proxy cannot work in a browser.
    let options = ConnectOptions::new()
        .credentials("alice".to_owned(), "x".to_owned())
        .package("kerberos".to_owned());
    assert!(
        SmbSession::connect("ws://127.0.0.1:1/".to_owned(), options)
            .await
            .is_err()
    );
}

/// Kerberos in WebAssembly against a real server: sspi's generator suspends at each KDC request, which `fetch`
/// posts to the KDC proxy.
#[wasm_bindgen_test]
async fn live_kerberos_through_a_kdc_proxy() {
    let (Some(url), Some(user), Some(password), Some(share), Some(kdc_proxy), Some(spn)) = (
        env("IRONSMB_WEB_TEST_LIVE_FWD"),
        env("IRONSMB_TEST_USER"),
        env("IRONSMB_TEST_PASSWORD"),
        env("IRONSMB_TEST_SHARE"),
        env("IRONSMB_TEST_KDC_PROXY"),
        env("IRONSMB_TEST_SPN"),
    ) else {
        return;
    };
    let server = spn.split_once('/').map_or(spn.as_str(), |(_, host)| host).to_owned();
    let options = ConnectOptions::new()
        .server_name(server)
        .credentials(user, password)
        .package("kerberos".to_owned())
        .kdc_proxy_url(kdc_proxy)
        .spn(spn);
    let mut session = SmbSession::connect(url, options).await.expect("Kerberos session");
    let tree = session.tree_connect(share).await.expect("tree connect");
    let name = "ironsmb-web-live.bin".to_owned();
    let data = pattern(200_000);
    tree.write_file(name.clone(), data.clone()).await.unwrap();
    assert_eq!(tree.read_file(name.clone()).await.unwrap(), data);
    tree.remove_file(name).await.unwrap();
    tree.disconnect().await.unwrap();
    session.close().await.unwrap();
}
