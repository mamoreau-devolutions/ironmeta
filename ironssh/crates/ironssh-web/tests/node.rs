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
    while let Some(data) = shell.read().await.expect("read") {
        output.extend(data);
    }
    assert_eq!(String::from_utf8(output).unwrap(), "$ typed\n$ ");
    assert_eq!(shell.exit_status(), Some(5));

    // Reading and writing side by side on one shell.
    let cat = session.exec_interactive("cat".to_owned()).await.unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let reader = async {
        let mut echoed = Vec::new();
        while let Some(chunk) = cat.read().await.expect("read") {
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

/// Forwarded connections as channels (the browser's port forwarding): the test server echoes `echo:7` and
/// the socket `/run/echo.sock`, and refuses other targets.
#[wasm_bindgen_test]
async fn forwarded_connections() {
    let Some(session) = connect().await else {
        return;
    };
    for channel in [
        session.open_tcp("echo".to_owned(), 7).await.unwrap(),
        session.open_unix_socket("/run/echo.sock".to_owned()).await.unwrap(),
    ] {
        channel.write(b"through the server".to_vec()).await.unwrap();
        channel.eof().await.unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < 18 {
            echoed.extend(channel.read().await.expect("read").expect("data"));
        }
        assert_eq!(echoed, b"through the server");
        channel.close().await.unwrap();
    }
    assert!(session.open_tcp("elsewhere".to_owned(), 22).await.is_err());
    assert!(
        session
            .open_unix_socket("/var/run/docker.sock".to_owned())
            .await
            .is_err()
    );
    session.close().await.unwrap();
}

/// Remote forwarding answered by the page: the server's connection back greets, and the page answers.
#[wasm_bindgen_test]
async fn remote_forwarding() {
    let Some(session) = connect().await else {
        return;
    };
    let listener = session.forward_remote("127.0.0.1".to_owned(), 0).await.unwrap();
    let port = listener.port();
    let channel = listener.accept().await.expect("connection");
    assert_eq!(
        (channel.peer_address(), channel.peer_port()),
        ("198.51.100.7".to_owned(), 5555)
    );
    channel.write(b"answer".to_vec()).await.unwrap();
    channel.eof().await.unwrap();
    let mut received = Vec::new();
    while let Some(data) = channel.read().await.expect("read") {
        received.extend(data);
    }
    assert_eq!(received, format!("hello from 127.0.0.1:{port}\nanswer").into_bytes());
    listener.close();
    assert!(listener.accept().await.is_none());

    let sockets = session.forward_remote_socket("/tmp/app.sock".to_owned()).await.unwrap();
    assert_eq!(sockets.port(), 0);
    let channel = sockets.accept().await.expect("connection");
    assert_eq!(channel.peer_address(), "");
    channel.eof().await.unwrap();
    let mut received = Vec::new();
    while let Some(data) = channel.read().await.expect("read") {
        received.extend(data);
    }
    assert_eq!(received, b"hello from /tmp/app.sock\n");
    session.close().await.unwrap();
}

/// Post-quantum key exchange by default (`IRONSSH_WEB_TEST_KEX`: the server's first method), and compression when asked for, through a transfer of many
/// packets of one zlib stream.
#[wasm_bindgen_test]
async fn compression_and_post_quantum_key_exchange() {
    let (Some(url), Some(user), Some(password)) = (
        env("IRONSSH_WEB_TEST_FWD"),
        env("IRONSSH_WEB_TEST_USER"),
        env("IRONSSH_WEB_TEST_PASSWORD"),
    ) else {
        return;
    };
    let options = SshOptions::new(user)
        .password(password)
        .accept_any_host_key()
        .compression();
    let session = SshSession::connect(url, options).await.expect("connect");
    let kex = env("IRONSSH_WEB_TEST_KEX").unwrap_or_else(|| "mlkem768x25519-sha256".to_owned());
    assert_eq!(session.key_exchange().unwrap(), kex);
    assert_eq!(session.compression().unwrap(), "zlib@openssh.com");
    let result = session.exec("flood 300000".to_owned()).await.unwrap();
    assert_eq!(result.exit_status(), Some(0));
    assert_eq!(result.stdout().len(), 300_000);
    session.close().await.unwrap();
}

/// Host key rotation: the test server announces a second key.
#[wasm_bindgen_test]
async fn host_keys_after_login() {
    let (Some(url), Some(user), Some(password)) = (
        env("IRONSSH_WEB_TEST_FWD"),
        env("IRONSSH_WEB_TEST_USER"),
        env("IRONSSH_WEB_TEST_PASSWORD"),
    ) else {
        return;
    };
    let options = SshOptions::new(user)
        .password(password)
        .accept_any_host_key()
        .update_host_keys();
    let session = SshSession::connect(url, options).await.expect("connect");
    let fingerprints = session.host_keys_sha256().await.unwrap();
    assert_eq!(fingerprints.length(), 2);
    // The key exchange's key is one of them.
    let current = session.host_key_sha256().unwrap();
    assert!((0..2).any(|i| js_sys::Uint8Array::new(&fingerprints.get(i)).to_vec() == current));
    session.close().await.unwrap();
}

#[wasm_bindgen_test]
async fn sftp() {
    let Some(session) = connect().await else {
        return;
    };
    let sftp = session.sftp().await.unwrap();
    sftp.mkdir("/web".into()).await.unwrap();
    let data: Vec<u8> = (0..400_000u32).map(|i| (i * 3 % 256) as u8).collect();
    sftp.write_file("/web/file.bin".into(), data.clone()).await.unwrap();
    assert!(sftp.read_file("/web/file.bin".into()).await.unwrap() == data);
    let stat = sftp.stat("/web/file.bin".into()).await.unwrap();
    assert_eq!(get(&stat, "size").as_f64(), Some(400_000.0));
    let list = sftp.list("/web".into()).await.unwrap();
    assert_eq!(list.length(), 1);
    assert_eq!(get(&list.get(0), "name").as_string().as_deref(), Some("file.bin"));
    assert_eq!(
        get(&sftp.stat("/web".into()).await.unwrap(), "isDirectory").as_bool(),
        Some(true)
    );
    sftp.rename("/web/file.bin".into(), "/web/b.bin".into()).await.unwrap();
    assert!(sftp.read_file("/web/file.bin".into()).await.is_err());
    sftp.remove("/web/b.bin".into()).await.unwrap();
    // A name that is not UTF-8 is used by its bytes.
    let bytes = |path: &[u8]| JsValue::from(js_sys::Uint8Array::from(path));
    sftp.write_file(bytes(b"/web/caf\xE9"), data.clone()).await.unwrap();
    let entry = sftp.list("/web".into()).await.unwrap().get(0);
    assert_eq!(get(&entry, "name").as_string().as_deref(), Some("caf\\xE9"));
    assert_eq!(js_sys::Uint8Array::new(&get(&entry, "nameBytes")).to_vec(), b"caf\xE9");
    let real = sftp.realpath(bytes(b"/web/caf\xE9")).await.unwrap();
    assert_eq!(js_sys::Uint8Array::new(&real).to_vec(), b"/web/caf\xE9");
    sftp.remove(real).await.unwrap();
    assert!(sftp.remove(JsValue::NULL).await.is_err());
    sftp.rmdir("/web".into()).await.unwrap();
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
