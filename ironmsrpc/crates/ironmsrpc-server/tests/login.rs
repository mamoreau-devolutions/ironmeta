//! The time that a client has to log in.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_server::{ConnectionConfig, Server, Services};
use ironmsrpc_tokio::{RpcClient, StreamTransport};

const ANY: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
/// More than the limit. The clock is paused: this takes no time.
const HOUR: Duration = Duration::from_secs(3600);

#[tokio::test(start_paused = true)]
async fn only_a_client_that_does_not_log_in_is_given_up() {
    let config = ConnectionConfig::new(Vec::new()).with_any_interface();
    let server = Server::new(Services::new(Vec::new()), config);

    let (_silent, near) = tokio::io::duplex(1024);
    let ended = tokio::time::timeout(HOUR, server.serve_stream(near)).await;
    assert!(ended.expect("the connection ends").is_err());

    let (client, near) = tokio::io::duplex(1024);
    let serving = tokio::spawn(async move { server.serve_stream(near).await });
    let binder = Binder::new(BindConfig::new(vec![ANY])).unwrap();
    let idle = RpcClient::bind(StreamTransport::new(client), binder).await.unwrap();
    tokio::time::sleep(HOUR).await;
    assert!(!serving.is_finished());
    idle.close().await.unwrap();
    serving.await.unwrap().unwrap();
}
