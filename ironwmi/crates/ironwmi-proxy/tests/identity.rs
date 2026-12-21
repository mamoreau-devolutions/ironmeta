//! The identity the proxy verified reaches the `Upstream` that picks the server credentials: NTLM (with and
//! without a domain) and HTTP Basic, which the proxy accepts only when enabled, and over HTTP only with
//! `allow_unencrypted`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::string_slice)]

use std::sync::{Arc, Mutex};

use ironwmi_proxy::{AllowAll, AuthMethod, ClientIdentity, Upstream, WinRmProxy};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Settings, Value, request, wmi_resource_uri};
use ironwmi_tokio::{Credentials, WinRmClient, WinRmConnector};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const NAMESPACE: &str = "root\\cimv2";

/// The upstream of every client, recording who asked.
#[derive(Clone)]
struct Recording {
    connector: WinRmConnector,
    seen: Arc<Mutex<Vec<ClientIdentity>>>,
}

impl Upstream for Recording {
    fn connector(&self, _user: &str) -> Option<WinRmConnector> {
        unreachable!("the proxy asks connector_for")
    }

    fn connector_for(&self, identity: &ClientIdentity) -> Option<WinRmConnector> {
        self.seen.lock().unwrap().push(identity.clone());
        Some(self.connector.clone())
    }
}

async fn setup(config: ServerConfig) -> (WinRmServer, WinRmProxy, Arc<Mutex<Vec<ClientIdentity>>>) {
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("System".into()))
            .with("Handle", Value::Text("4".into())),
    );
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = Recording {
        connector: WinRmConnector::http(
            &server.address().to_string(),
            Credentials::new("service".to_owned(), "server secret".to_owned()),
        ),
        seen: Arc::clone(&seen),
    };
    let proxy = WinRmProxy::start(config, upstream, AllowAll).await.unwrap();
    (server, proxy, seen)
}

/// A `Get` of `Win32_Process.Handle=4` over plain HTTP with `authorization`: the status and the body.
async fn basic_get(proxy: &WinRmProxy, authorization: &str) -> (u16, String) {
    let address = proxy.address();
    let envelope = request::get(&wmi_resource_uri(NAMESPACE, "Win32_Process"), &[("Handle", "4")])
        .envelope(&Settings::new(format!("http://{address}/wsman")), "uuid:1");
    let mut tcp = TcpStream::connect(address).await.unwrap();
    let head = format!(
        "POST /wsman HTTP/1.1\r\nHost: {address}\r\nAuthorization: {authorization}\r\n\
         Content-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {}\r\n\r\n",
        envelope.len()
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(envelope.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tcp.read(&mut chunk).await.unwrap();
        if n == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&response);
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().to_owned())
                })
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            if response.len() >= end + 4 + length {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn basic(user: &str, password: &str) -> String {
    use std::fmt::Write as _;
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = format!("{user}:{password}").into_bytes();
    let mut out = String::from("Basic ");
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let _ = write!(out, "{}", ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn ntlm_identity() {
    let (_server, proxy, seen) = setup(ServerConfig::with_user("alice", "proxy secret")).await;
    for user in ["TEST\\alice", "alice"] {
        let mut client = WinRmClient::connect_ntlm(
            &proxy.address().to_string(),
            Credentials::new(user.to_owned(), "proxy secret".to_owned()),
            NAMESPACE,
        )
        .await
        .expect("connect");
        assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 1);
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            ClientIdentity {
                user: "alice".into(),
                domain: Some("TEST".into()),
                method: AuthMethod::Ntlm
            },
            ClientIdentity {
                user: "alice".into(),
                domain: None,
                method: AuthMethod::Ntlm
            },
        ]
    );
    assert_eq!(seen[0].name(), "TEST\\alice");
}

#[tokio::test(flavor = "multi_thread")]
async fn basic_identity() {
    let mut config = ServerConfig::with_user("alice", "proxy secret");
    config.allow_basic = true;
    config.allow_unencrypted = true;
    let (_server, proxy, seen) = setup(config).await;

    let (status, body) = basic_get(&proxy, &basic("TEST\\alice", "proxy secret")).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("System"), "{body}");
    let (status, _) = basic_get(&proxy, &basic("alice", "wrong")).await;
    assert_eq!(status, 401);
    let (status, _) = basic_get(&proxy, &basic("OTHER\\alice", "proxy secret")).await;
    assert_eq!(status, 401);
    assert_eq!(
        seen.lock().unwrap().clone(),
        [ClientIdentity {
            user: "alice".into(),
            domain: Some("TEST".into()),
            method: AuthMethod::Basic
        }]
    );

    // Not enabled, or over HTTP without allow_unencrypted: refused before the upstream is asked.
    let mut no_unencrypted = ServerConfig::with_user("alice", "proxy secret");
    no_unencrypted.allow_basic = true;
    let mut no_basic = ServerConfig::with_user("alice", "proxy secret");
    no_basic.allow_unencrypted = true;
    for config in [no_unencrypted, no_basic] {
        let (_server, proxy, seen) = setup(config).await;
        let (status, _) = basic_get(&proxy, &basic("alice", "proxy secret")).await;
        assert_eq!(status, 401);
        assert!(seen.lock().unwrap().is_empty());
    }
}
