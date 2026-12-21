//! `ironsql-async` through a `/jet/fwd/tls` stand-in (TLS run by the "gateway", TDS 8.0 over it) against a real
//! SQL Server whose Extended Protection is set to Required: skipped unless
//! `IRONSQL_LAB_SERVER` (host name), `RDP_USERNAME` (`DOMAIN\user`), `RDP_PASSWORD` and
//! `IRONSQL_LAB_EXTENDED_PROTECTION=required` are set.

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::print_stderr, reason = "says why a test is skipped")]

use std::sync::Arc;

use futures_util::io::AsyncWriteExt as _;
use ironsql_async::connector::SspiBackend;
use ironsql_async::{
    Client, Config, ConnectOptions, Credentials, RustlsConnector, SspiCredentials, SspiPackage, TlsConnector as _,
    TlsOptions,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt as _;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    host: String,
    username: String,
    password: String,
}

impl Lab {
    fn get() -> Option<Self> {
        let lab = (|| {
            (env("IRONSQL_LAB_EXTENDED_PROTECTION")? == "required").then_some(())?;
            Some(Self {
                host: env("IRONSQL_LAB_SERVER")?,
                username: env("RDP_USERNAME")?,
                password: env("RDP_PASSWORD")?,
            })
        })();
        if lab.is_none() {
            eprintln!(
                "skipping: IRONSQL_LAB_SERVER, RDP_USERNAME, RDP_PASSWORD or IRONSQL_LAB_EXTENDED_PROTECTION=required \
                 is not set"
            );
        }
        lab
    }

    fn config(&self, package: SspiPackage) -> Config {
        let username = match package {
            SspiPackage::Kerberos => {
                let account = self.username.rsplit('\\').next().unwrap_or_default();
                let realm = self
                    .host
                    .split_once('.')
                    .map(|(_, d)| d.to_ascii_uppercase())
                    .unwrap_or_default();
                format!("{account}@{realm}")
            }
            _ => self.username.clone(),
        };
        let mut config = Config::from_connection_string(&format!(
            "Server={},1433;Encrypt=Strict;TrustServerCertificate=true;Connect Timeout=30",
            self.host
        ))
        .unwrap();
        config.credentials = Credentials::Sspi(SspiCredentials {
            package,
            backend: SspiBackend::Portable,
            username,
            password: self.password.clone(),
            ..SspiCredentials::default()
        });
        config
    }
}

fn rustls() -> RustlsConnector {
    RustlsConnector::new(Arc::new(rustls_rustcrypto::provider()))
}

async fn scheme(client: &mut Client) -> String {
    let row = client
        .simple_query("SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID")
        .await
        .unwrap()
        .into_row()
        .unwrap();
    row.get::<String>(0).unwrap()
}

/// Over TLS 1.3 (TDS 8.0, the gateway's TLS) SQL Server checks the service binding, not a channel binding: Kerberos
/// passes, with nothing from the TLS session; sspi-rs NTLM names no SPN (`MsvAvTargetName`) and is refused.
#[tokio::test]
async fn windows_logins_over_a_gateway_tls() {
    let Some(lab) = Lab::get() else {
        return;
    };
    for (package, passes) in [(SspiPackage::Kerberos, true), (SspiPackage::Ntlm, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let host = lab.host.clone();
        let gateway = async move {
            let (client_side, _) = listener.accept().await.unwrap();
            let upstream = TcpStream::connect((host.as_str(), 1433)).await.unwrap().compat();
            let options = TlsOptions {
                server_name: host.clone(),
                trust_server_certificate: true,
                alpn_tds8: true,
                ..TlsOptions::default()
            };
            let framed = ironsql_async::PreloginFramed::new(Box::new(upstream) as ironsql_async::BoxStream, false);
            let tls = rustls().connect(framed, &options).await.unwrap();
            let (mut tls_read, mut tls_write) = futures_util::io::AsyncReadExt::split(tls);
            let (mut client_read, mut client_write) = futures_util::io::AsyncReadExt::split(client_side.compat());
            let up = async {
                let _ = futures_util::io::copy(&mut client_read, &mut tls_write).await;
                let _ = tls_write.close().await;
            };
            let down = async {
                let _ = futures_util::io::copy(&mut tls_read, &mut client_write).await;
                let _ = client_write.close().await;
            };
            futures_util::future::join(up, down).await;
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap().compat();
            let options = ConnectOptions {
                transport_is_tls: true,
                ..ConnectOptions::default()
            };
            match Client::connect(stream, lab.config(package), options).await {
                Ok(mut client) => {
                    assert!(passes, "{package:?} accepted");
                    assert_eq!(scheme(&mut client).await, "KERBEROS");
                    client.close().await.unwrap();
                }
                Err(error) => {
                    assert!(!passes, "{package:?}: {error}");
                    assert_eq!(error.code(), Some(18452), "{error}");
                }
            }
        };
        futures_util::future::join(gateway, client).await;
    }
}
