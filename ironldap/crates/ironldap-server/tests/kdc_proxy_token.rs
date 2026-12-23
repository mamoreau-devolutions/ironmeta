//! The URL of a KDC proxy may hold a token, as that of Devolutions Gateway does: it is in no error, `Debug` output or
//! log of these crates.
//!
//! A test binary of its own, as it collects the logs of the whole process.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::{Arc, Mutex};

use ironldap_connector::{Credentials, SspiPackage};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, ClientConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const TOKEN: &str = "made-up-token";

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A KDC proxy that refuses every request; returns its port.
async fn refusing_proxy() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let _ = tcp.read(&mut [0; 4096]).await;
            let _ = tcp.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_stays_out_of_errors_and_logs() {
    let logs = Logs::default();
    let writer = logs.clone();
    // Without sspi-rs, whose logs are its own.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("trace,sspi=off"))
        .with_writer(move || writer.clone())
        .init();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Server::new(Directory::new(), ServerConfig::default());
    tokio::spawn(async move { server.listen(listener).await });
    let proxy = refusing_proxy().await;

    for url in [
        format!("http://127.0.0.1:{proxy}/jet/KdcProxy/{TOKEN}"),
        format!("http://127.0.0.1:{proxy}?token={TOKEN}"),
        // It has no TLS.
        format!("https://127.0.0.1:{proxy}/jet/KdcProxy/{TOKEN}"),
        // Not a URL.
        format!("https://127.0.0.1:port/jet/KdcProxy/{TOKEN}"),
    ] {
        let credentials = Credentials::new("alice@EXAMPLE.COM", "password")
            .with_package(SspiPackage::Kerberos)
            .with_kdc_url(&url);
        let config = ClientConfig::new("127.0.0.1")
            .with_port(port)
            .with_auth(Auth::Sasl(credentials));
        let error = common::connect(&config).await.unwrap_err();
        let mut texts = vec![format!("{config:?}"), format!("{error:?} {error:#?}")];
        let mut next: Option<&dyn std::error::Error> = Some(&error);
        while let Some(error) = next {
            texts.push(error.to_string());
            next = error.source();
        }
        assert!(
            url.contains(":port") || error.to_string().contains("KDC proxy 127.0.0.1"),
            "{texts:#?}"
        );
        assert!(texts.iter().all(|text| !text.contains(TOKEN)), "{texts:#?}");
    }

    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let leaks: Vec<_> = logs.lines().filter(|line| line.contains(TOKEN)).collect();
    assert!(logs.contains("starting SSPI"), "nothing is logged");
    assert!(leaks.is_empty(), "{leaks:#?}");
}
