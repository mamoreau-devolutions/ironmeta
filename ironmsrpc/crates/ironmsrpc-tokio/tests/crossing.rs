//! What happens to a connection at the same time, in an order that the test forces. The clock is that of the test: a wait
//! that nothing ends reaches its limit at once.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder, MAX_STUB_SIZE};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_pdu::{BindAck, ContextResult, NDR20, Pdu, PduBody, PfcFlags, Response, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, StubInput, StubOutput};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OTHER: SyntaxId = SyntaxId::new(Uuid::new(0x8765_4321, 0x0FED, 0xCBA9, [8, 7, 6, 5, 4, 3, 2, 1]), 2, 0);
const LIMIT: Duration = Duration::from_secs(60);

/// Reads the bind, and accepts it.
async fn accept(server: &mut DuplexStream) {
    let mut header = [0; 16];
    server.read_exact(&mut header).await.unwrap();
    let len = usize::from(u16::from_le_bytes([header[8], header[9]]));
    let mut bytes = header.to_vec();
    bytes.resize(len, 0);
    server.read_exact(&mut bytes[16..]).await.unwrap();
    let pdu = Pdu::decode(&mut ReadCursor::new(&bytes)).unwrap();
    let PduBody::Bind(bind) = pdu.body else {
        panic!("not a bind")
    };
    let results = bind
        .contexts
        .iter()
        .map(|context| match context.transfer_syntaxes[0].bind_time_features() {
            Some(features) => ContextResult::negotiate_ack(features),
            None => ContextResult::accepted(NDR20),
        })
        .collect();
    let ack = BindAck {
        results,
        ..BindAck::default()
    };
    let ack = encode_vec(&Pdu::new(pdu.call_id, PduBody::BindAck(ack))).unwrap();
    server.write_all(&ack).await.unwrap();
}

/// A client bound to a server that the test plays.
async fn connect() -> (RpcClient<StreamTransport<DuplexStream>>, DuplexStream) {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let binder = Binder::new(BindConfig::new(vec![ECHO]).with_ndr64(false)).unwrap();
    let (client, ()) = tokio::join!(
        RpcClient::bind(StreamTransport::new(client), binder),
        accept(&mut server)
    );
    (client.unwrap(), server)
}

/// Calls that wait for their turn behind the request of a streaming call when the connection ends: they waited for ever.
#[tokio::test(start_paused = true)]
async fn the_connection_ends_while_calls_wait_for_their_turn() {
    let (client, server) = connect().await;
    let streaming = client.start_call(&ECHO, 3, None).await.unwrap();
    let results = tokio::time::timeout(LIMIT, async {
        tokio::join!(
            client.call(&ECHO, 1, None, b""),
            client.start_call(&ECHO, 3, None),
            client.alter_context(OTHER, false),
            client.alter_context(OTHER, false),
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                drop(server);
            }
        )
    })
    .await
    .expect("the calls learn it");
    assert!(matches!(results.0, Err(Error::Closed)), "{:?}", results.0);
    assert!(matches!(results.1, Err(Error::Closed)), "{:?}", results.1);
    assert!(matches!(results.2, Err(Error::Closed)), "{:?}", results.2);
    assert!(matches!(results.3, Err(Error::Closed)), "{:?}", results.3);
    drop(streaming);
}

/// The server ends its side while it no longer reads: a streaming call waited for ever for its last send to be written.
#[tokio::test(start_paused = true)]
async fn the_connection_ends_while_a_request_is_stuck() {
    let (client, mut server) = connect().await;
    let mut streaming = client.start_call(&ECHO, 3, None).await.unwrap();
    streaming.send(&vec![0; 1 << 20]).await.unwrap();
    let (sent, ()) = tokio::time::timeout(LIMIT, async {
        tokio::join!(streaming.send(b"more"), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            server.shutdown().await.unwrap();
        })
    })
    .await
    .expect("the call learns it");
    assert!(matches!(sent, Err(Error::Closed)), "{sent:?}");
    drop(streaming);
    // Nor does the end of the client wait for what was not written.
    tokio::time::timeout(Duration::from_secs(1), client.close())
        .await
        .expect("the client ends")
        .unwrap();
}

/// A client is dropped while the server no longer reads: what was left to write held the connection open for ever.
#[tokio::test(start_paused = true)]
async fn a_client_is_dropped_while_a_request_is_stuck() {
    let (client, mut server) = connect().await;
    let mut streaming = client.start_call(&ECHO, 3, None).await.unwrap();
    streaming.send(&vec![0; 1 << 20]).await.unwrap();
    drop(streaming);
    drop(client);
    tokio::time::sleep(LIMIT).await;
    // What the server finds when it reads at last: what had been written, then the end.
    let mut rest = Vec::new();
    tokio::time::timeout(LIMIT, server.read_to_end(&mut rest))
        .await
        .expect("the connection ended")
        .unwrap();
    assert!(rest.len() <= 64 * 1024, "{} bytes", rest.len());
}

/// A client is dropped right after a call that it did not wait for: the server gets all of it.
#[tokio::test(start_paused = true)]
async fn a_client_is_dropped_before_its_request_is_written() {
    let (client, mut server) = connect().await;
    let mut streaming = client.start_call(&ECHO, 3, None).await.unwrap();
    streaming.send(&vec![0; 1 << 20]).await.unwrap();
    drop(streaming);
    drop(client);
    let mut rest = Vec::new();
    tokio::time::timeout(LIMIT, server.read_to_end(&mut rest))
        .await
        .expect("the connection ends")
        .unwrap();
    assert!(rest.len() > 1 << 20, "{} bytes", rest.len());
}

struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, _: &CallInfo<'_>, _: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(stub.to_vec())
    }

    fn streams(&self, opnum: u16) -> bool {
        opnum == 1
    }

    fn call_streaming(
        &self,
        _: &CallInfo<'_>,
        _: u16,
        input: &mut StubInput,
        output: &mut StubOutput,
    ) -> Result<(), u32> {
        let stub: Vec<u8> = input.flatten().collect();
        output.send(stub);
        Ok(())
    }
}

/// The context of an interface is replaced while a call waits for its turn: the call failed, as its context was gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_context_replaced_while_a_call_waits_for_its_turn() {
    let server = Server::new(Services::new(vec![Arc::new(Echo)]), ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![ECHO]).with_ndr64(false)).unwrap();
    let client = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    let first = client.context(&ECHO).unwrap();
    let streaming = client.start_call(&ECHO, 1, None).await.unwrap();
    let limit = Duration::from_secs(20);
    // They take their turns in this order; the second streaming call keeps its own until the context is replaced.
    let (altered, second, answer, ()) = tokio::time::timeout(limit, async {
        tokio::join!(
            biased;
            client.alter_context(ECHO, false),
            async {
                let second = client.start_call(&ECHO, 1, None).await.unwrap();
                while client.context(&ECHO).unwrap() == first {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                second.finish(b"second").unwrap().collect().await
            },
            client.call(&ECHO, 0, None, b"third"),
            async {
                streaming.finish(b"first").unwrap().collect().await.unwrap();
            }
        )
    })
    .await
    .unwrap();
    assert_ne!(altered.unwrap().context_id, first.context_id);
    assert_eq!(second.unwrap(), b"second");
    assert_eq!(answer.unwrap(), b"third");
}

/// Reads one PDU of the client.
async fn receive(server: &mut DuplexStream) -> Pdu {
    let mut bytes = vec![0; 16];
    server.read_exact(&mut bytes).await.unwrap();
    bytes.resize(usize::from(u16::from_le_bytes([bytes[8], bytes[9]])), 0);
    server.read_exact(&mut bytes[16..]).await.unwrap();
    Pdu::decode(&mut ReadCursor::new(&bytes)).unwrap()
}

/// Part of the response to a call on the first interface.
fn response(call_id: u32, stub: &[u8], flags: PfcFlags) -> Vec<u8> {
    let response = Response {
        context_id: 0,
        stub_data: stub.to_vec(),
        ..Response::default()
    };
    encode_vec(&Pdu::new(call_id, PduBody::Response(response)).with_flags(flags)).unwrap()
}

/// A response larger than the client takes failed the whole connection, with its other calls.
#[tokio::test]
async fn a_response_that_is_too_large_fails_its_call_only() {
    let (client, mut server) = connect().await;
    let serving = async {
        let large = receive(&mut server).await.call_id;
        let other = receive(&mut server).await.call_id;
        let part = vec![0; 60_000];
        let mut flags = PfcFlags::FIRST_FRAG;
        for _ in 0..=MAX_STUB_SIZE / part.len() {
            server.write_all(&response(large, &part, flags)).await.unwrap();
            flags = PfcFlags::empty();
        }
        // The client tells the server to stop, which had more on its way.
        let orphaned = receive(&mut server).await;
        assert_eq!((orphaned.call_id, orphaned.body), (large, PduBody::Orphaned));
        server.write_all(&response(large, &part, flags)).await.unwrap();
        server
            .write_all(&response(large, &part, PfcFlags::LAST_FRAG))
            .await
            .unwrap();
        server
            .write_all(&response(other, b"other", PfcFlags::SINGLE_FRAG))
            .await
            .unwrap();
    };
    let (large, other, ()) = tokio::time::timeout(LIMIT, async {
        tokio::join!(
            client.call(&ECHO, 1, None, b""),
            client.call(&ECHO, 1, None, b""),
            serving
        )
    })
    .await
    .unwrap();
    assert!(
        matches!(large, Err(Error::Fault { status, .. }) if status == status::NCA_S_OUT_ARGS_TOO_BIG),
        "{large:?}"
    );
    assert_eq!(other.unwrap(), b"other");
}
