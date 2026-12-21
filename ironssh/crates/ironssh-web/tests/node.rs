//! The WebAssembly build in Node.js (its WebSocket is the browser's), against the test server behind
//! ironssh-async's `/jet/fwd/tcp` stand-in. Start it, put its variables in the environment, then run:
//!
//! ```sh
//! cargo run -p ironssh-async --example gateway_standin   # prints IRONSSH_WEB_TEST_* lines
//! CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
//!     cargo test -p ironssh-web --target wasm32-unknown-unknown
//! ```
//!
//! Without the variables the tests return at once.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironssh_web::{SshOptions, SshSession};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

/// `process.env[name]`, in Node.js.
fn env(name: &str) -> Option<String> {
    let global = js_sys::global();
    let process = js_sys::Reflect::get(&global, &JsValue::from_str("process")).ok()?;
    let env = js_sys::Reflect::get(&process, &JsValue::from_str("env")).ok()?;
    js_sys::Reflect::get(&env, &JsValue::from_str(name)).ok()?.as_string()
}

fn get(object: &JsValue, key: &str) -> JsValue {
    js_sys::Reflect::get(object, &JsValue::from_str(key)).unwrap()
}

async fn connect() -> Option<SshSession> {
    let (url, user, password) = (
        env("IRONSSH_WEB_TEST_FWD")?,
        env("IRONSSH_WEB_TEST_USER")?,
        env("IRONSSH_WEB_TEST_PASSWORD")?,
    );
    let options = SshOptions::new(user).password(password).accept_any_host_key();
    Some(SshSession::connect(url, options).await.expect("connect"))
}

#[wasm_bindgen_test]
async fn exec_and_shell() {
    let Some(session) = connect().await else {
        return;
    };
    assert!(session.server_identification().unwrap().starts_with("SSH-2.0-"));
    assert_eq!(session.host_key_sha256().unwrap().len(), 32);
    let result = session.exec("echo from wasm".to_owned()).await.unwrap();
    assert_eq!(result.stdout_text(), "from wasm\n");
    assert_eq!(result.exit_status(), Some(0));

    let shell = session.shell("xterm-256color".to_owned(), 80, 24).await.unwrap();
    shell.resize(100, 30).await.unwrap();
    shell.write(b"echo typed\nexit 5\n".to_vec()).await.unwrap();
    let mut output = Vec::new();
    while let Some(data) = shell.read().await {
        output.extend(data);
    }
    assert_eq!(String::from_utf8(output).unwrap(), "$ typed\n$ ");
    assert_eq!(shell.exit_status(), Some(5));

    // Reading and writing side by side on one shell.
    let cat = session.exec_interactive("cat".to_owned()).await.unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let reader = async {
        let mut echoed = Vec::new();
        while let Some(chunk) = cat.read().await {
            echoed.extend(chunk);
        }
        echoed
    };
    let writer = async {
        for piece in data.chunks(50_000) {
            cat.write(piece.to_vec()).await.unwrap();
        }
        cat.eof().await.unwrap();
    };
    let (echoed, ()) = futures_util::future::join(reader, writer).await;
    assert!(echoed == data);
    session.close().await.unwrap();
    assert!(session.exec("echo".to_owned()).await.is_err(), "closed");
}

#[wasm_bindgen_test]
async fn sftp() {
    let Some(session) = connect().await else {
        return;
    };
    let sftp = session.sftp().await.unwrap();
    sftp.mkdir("/web".to_owned()).await.unwrap();
    let data: Vec<u8> = (0..400_000u32).map(|i| (i * 3 % 256) as u8).collect();
    sftp.write_file("/web/file.bin".to_owned(), data.clone()).await.unwrap();
    assert!(sftp.read_file("/web/file.bin".to_owned()).await.unwrap() == data);
    let stat = sftp.stat("/web/file.bin".to_owned()).await.unwrap();
    assert_eq!(get(&stat, "size").as_f64(), Some(400_000.0));
    let list = sftp.list("/web".to_owned()).await.unwrap();
    assert_eq!(list.length(), 1);
    assert_eq!(get(&list.get(0), "name").as_string().as_deref(), Some("file.bin"));
    assert_eq!(
        get(&sftp.stat("/web".to_owned()).await.unwrap(), "isDirectory").as_bool(),
        Some(true)
    );
    sftp.rename("/web/file.bin".to_owned(), "/web/b.bin".to_owned())
        .await
        .unwrap();
    assert!(sftp.read_file("/web/file.bin".to_owned()).await.is_err());
    sftp.remove("/web/b.bin".to_owned()).await.unwrap();
    sftp.rmdir("/web".to_owned()).await.unwrap();
    session.close().await.unwrap();
}

#[wasm_bindgen_test]
async fn the_host_key_must_be_trusted() {
    let Some(url) = env("IRONSSH_WEB_TEST_FWD") else {
        return;
    };
    // No fingerprint and no acceptAnyHostKey: refused before connecting.
    assert!(
        SshSession::connect(
            url.clone(),
            SshOptions::new("user".to_owned()).password("secret".to_owned())
        )
        .await
        .is_err()
    );
    // A fingerprint that is not the server's: refused during the key exchange.
    let options = SshOptions::new("user".to_owned())
        .password("secret".to_owned())
        .host_key_sha256(vec![0; 32]);
    assert!(SshSession::connect(url, options).await.is_err());
}

#[wasm_bindgen_test]
async fn kerberos_needs_a_kdc_proxy() {
    let Some(url) = env("IRONSSH_WEB_TEST_FWD") else {
        return;
    };
    let options = SshOptions::new("user@EXAMPLE.COM".to_owned())
        .password("secret".to_owned())
        .kerberos("server".to_owned(), "tcp://kdc:88".to_owned())
        .accept_any_host_key();
    assert!(SshSession::connect(url, options).await.is_err());
}
