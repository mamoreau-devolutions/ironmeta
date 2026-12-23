//! The end of a connection to a server that stopped reading: the client waited for it, for ever.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::{Uuid, encode_vec};
use ironmsrpc_pdu::{BindAck, BindTimeFeatures, ContextResult, NDR20, Pdu, PduBody, SyntaxId};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const INTERFACE: SyntaxId = SyntaxId::new(Uuid::new(1, 2, 3, [4; 8]), 1, 0);

#[tokio::test(start_paused = true)]
async fn a_server_that_stops_reading() {
    let (client, mut server) = tokio::io::duplex(4096);
    let serving = tokio::spawn(async move {
        // The bind, and its answer.
        let mut bind = vec![0; 16];
        server.read_exact(&mut bind).await.unwrap();
        let len = usize::from(u16::from_le_bytes([bind[8], bind[9]]));
        bind.resize(len, 0);
        server.read_exact(&mut bind[16..]).await.unwrap();
        let ack = BindAck {
            max_xmit_frag: 5840,
            max_recv_frag: 5840,
            assoc_group_id: 1,
            secondary_address: String::new(),
            results: vec![
                ContextResult::accepted(NDR20),
                ContextResult::negotiate_ack(BindTimeFeatures::all()),
            ],
        };
        let ack = encode_vec(&Pdu::new(1, PduBody::BindAck(ack))).unwrap();
        server.write_all(&ack).await.unwrap();
        server
    });
    let binder = Binder::new(BindConfig::new(vec![INTERFACE]).with_ndr64(false)).unwrap();
    let rpc = RpcClient::bind(StreamTransport::new(client), binder).await.unwrap();
    let _server = serving.await.unwrap();
    let stub = vec![0; 100_000];
    let call = rpc.call(&INTERFACE, 0, None, &stub);
    assert!(tokio::time::timeout(Duration::from_millis(100), call).await.is_err());
    let closed = tokio::time::timeout(Duration::from_secs(60), rpc.close()).await;
    assert!(matches!(closed.expect("the client gives up"), Err(Error::Io(_))));
}
