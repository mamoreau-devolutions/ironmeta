//! Servers that do not go through with the authentication, or whose answers cannot be read.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwmi_server::compat::TokioIo;
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_winrm::{AuthPackage, Credentials, NoKdc, Target, WinRmClient};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::TcpStream;

const UNAVAILABLE: &str = "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n";

fn credentials() -> Credentials {
    Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm)
}

/// The end of the client of a connection to a server that says `answer` to each request, after `relayed` ones that
/// `upstream` answered.
fn server(answer: &'static str, upstream: Option<TcpStream>, relayed: usize) -> TokioIo<DuplexStream> {
    let (client, mut server) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let mut buffer = vec![0; 1 << 16];
        if let Some(mut upstream) = upstream {
            for _ in 0..relayed {
                let n = server.read(&mut buffer).await.unwrap();
                upstream.write_all(&buffer[..n]).await.unwrap();
                let n = upstream.read(&mut buffer).await.unwrap();
                server.write_all(&buffer[..n]).await.unwrap();
            }
        }
        while let Ok(1..) = server.read(&mut buffer).await {
            if server.write_all(answer.as_bytes()).await.is_err() {
                break;
            }
        }
    });
    TokioIo(client)
}

/// It was taken for authenticated: over HTTPS, where nothing else tells, it could be anyone.
#[tokio::test]
async fn a_server_that_skips_the_authentication_is_refused() {
    for answer in [UNAVAILABLE, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"] {
        let stream = server(answer, None, 0);
        let target = Target::https("server");
        let connected = WinRmClient::connect(stream, &target, &credentials(), "root\\cimv2", &mut NoKdc).await;
        assert!(connected.is_err(), "{answer}");
    }
}

/// The server may count one message more or less than the client from then on.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_with_an_unreadable_answer_is_not_usable() {
    let real = WinRmServer::start(ServerConfig::with_user("alice", "secret"), Repository::new())
        .await
        .unwrap();
    let upstream = TcpStream::connect(real.address()).await.unwrap();
    let stream = server(UNAVAILABLE, Some(upstream), 2);
    let target = Target::http("server");
    let mut client = WinRmClient::connect(stream, &target, &credentials(), "root\\cimv2", &mut NoKdc)
        .await
        .unwrap();
    assert!(client.identify().await.is_err());
    assert!(!client.is_usable());
}
