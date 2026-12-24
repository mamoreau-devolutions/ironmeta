//! The URL of a KDC proxy may hold a token, as that of Devolutions Gateway does: it is in no error, and in no log of
//! these crates. Nor is what may be the end of a password in a connection string.
//!
//! A test binary of its own, as it collects the logs of the whole process.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::sync::{Arc, Mutex};

use ironsql_server::{Handler, Query, Reply, ServerConfig, Session};
use ironsql_tokio::{Client, Config, Credentials, SspiBackend, SspiCredentials, SspiPackage};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tracing_subscriber::EnvFilter;

#[path = "../../ironsql-proxy/tests/common/net.rs"]
mod net;

use net::{MemoryListener, MemoryServer};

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

struct Nothing;

impl Handler for Nothing {
    async fn query(&self, _session: &mut Session, _query: Query) -> Vec<Reply> {
        Vec::new()
    }
}

/// A KDC proxy that refuses every request; returns its port.
fn refusing_proxy() -> u16 {
    let mut listener = MemoryListener::bind();
    let port = listener.address().port();
    tokio::spawn(async move {
        loop {
            let mut stream = listener.accept().await;
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        }
    });
    port
}

#[tokio::test]
async fn the_token_of_a_kdc_proxy_stays_out_of_errors_and_logs() {
    let logs = Logs::default();
    let writer = logs.clone();
    // Without sspi-rs, whose warning about a KDC that fails has its whole URL.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("trace,sspi=off"))
        .with_writer(move || writer.clone())
        .init();
    let server = MemoryServer::start(ServerConfig::default(), Nothing);
    ironsql_tokio::testing::set_connector(|_, port| net::connect(port).ok());
    let proxy = refusing_proxy();

    for package in [SspiPackage::Kerberos, SspiPackage::Negotiate] {
        for url in [
            format!("http://127.0.0.1:{proxy}/jet/KdcProxy/{TOKEN}"),
            format!("http://127.0.0.1:{proxy}/jet/KdcProxy?token={TOKEN}"),
            // Neither TLS nor a proxy at all.
            format!("https://127.0.0.1:{proxy}/jet/KdcProxy/{TOKEN}?token={TOKEN}"),
        ] {
            let mut config = Config::from_connection_string(&format!(
                "Server=127.0.0.1,{};Encrypt=false;ConnectRetryCount=0",
                server.address().port()
            ))
            .unwrap();
            config.credentials = Credentials::Sspi(SspiCredentials {
                package,
                backend: SspiBackend::Portable,
                username: String::from("alice@EXAMPLE.COM"),
                password: String::from("password"),
                kdc_url: Some(url),
                ..SspiCredentials::default()
            });
            let mut texts = vec![format!("{config:?}")];
            match Client::connect(config).await {
                // The server takes the NTLM that Negotiate falls back to.
                Ok(client) => {
                    assert_eq!(package, SspiPackage::Negotiate);
                    texts.push(format!("{client:?}"));
                }
                Err(error) => {
                    texts.push(format!("{error:?} {error:#?}"));
                    let mut next: Option<&dyn std::error::Error> = Some(&error);
                    while let Some(error) = next {
                        texts.push(error.to_string());
                        next = error.source();
                    }
                    assert!(texts.iter().any(|text| text.contains("KDC proxy http")), "{texts:#?}");
                }
            }
            assert!(texts.iter().all(|text| !text.contains(TOKEN)), "{texts:#?}");
        }
    }

    // A semicolon in a password without quotes: what follows is an unknown key.
    Config::from_connection_string(&format!("Server=db;Password=x;{TOKEN}=y")).unwrap();

    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let leaks = logs.lines().filter(|line| line.contains(TOKEN)).collect::<Vec<_>>();
    assert!(logs.contains("starting SSPI"), "nothing is logged");
    assert!(leaks.is_empty(), "{leaks:#?}");
}
