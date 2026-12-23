//! A server without a file handle left for a connection goes on once it has some again: it ended for good. Alone in its
//! process, whose handles it takes, and on TCP: only a listener needs a handle for each connection.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{RpcClient, StreamTransport};

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(1, 2, 3, [4; 8]), 1, 0);

struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, _call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(stub.to_vec())
    }
}

#[tokio::test]
async fn a_server_without_file_handles() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // It waits to be accepted.
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let mut files = Vec::new();
    while files.len() < 200_000 {
        match File::open("/dev/null") {
            Ok(file) => files.push(file),
            Err(_) => break,
        }
    }
    if files.len() == 200_000 {
        return; // The limit is too high to get to.
    }
    let services = Services::new(vec![Arc::new(Echo) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let serving = tokio::spawn(async move { server.serve_tcp(listener).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!serving.is_finished(), "the server ended");
    drop(files);

    let binder = Binder::new(BindConfig::new(vec![ECHO])).unwrap();
    let call = async {
        let rpc = RpcClient::bind(StreamTransport::new(client), binder).await?;
        rpc.call(&ECHO, 0, None, b"hello").await
    };
    let answer = tokio::time::timeout(Duration::from_secs(20), call).await;
    assert_eq!(answer.expect("the server goes on").unwrap(), b"hello");
}
