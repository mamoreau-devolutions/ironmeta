//! Streaming calls whose fragments interleave, as raw PDUs: this workspace's client sends one request at a time.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unused_crate_dependencies
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_pdu::{Bind, ContextElement, NDR20, Pdu, PduBody, PfcFlags, Request, SyntaxId};
use ironmsrpc_server::{CallInfo, ConnectionConfig, PipeEndpoint, Server, Service, Services, StubInput, StubOutput};
use ironmsrpc_tokio::RpcClient;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const INTERFACE: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OP_PLAIN: u16 = 0;
const OP_STREAM: u16 = 1;

/// Echoes its requests, whole or streamed.
struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        INTERFACE
    }

    fn call(&self, _: &CallInfo<'_>, _: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(stub.to_vec())
    }

    fn streams(&self, opnum: u16) -> bool {
        opnum == OP_STREAM
    }

    fn call_streaming(
        &self,
        _: &CallInfo<'_>,
        _: u16,
        input: &mut StubInput,
        output: &mut StubOutput,
    ) -> Result<(), u32> {
        let mut stub = Vec::new();
        for part in input.by_ref() {
            stub.extend(part);
        }
        output.send(stub);
        Ok(())
    }
}

fn bind() -> Vec<u8> {
    let bind = Bind {
        contexts: vec![ContextElement::new(0, INTERFACE, vec![NDR20])],
        ..Bind::default()
    };
    encode_vec(&Pdu::new(1, PduBody::Bind(bind))).unwrap()
}

fn request(call_id: u32, opnum: u16, flags: PfcFlags, stub: &[u8]) -> Vec<u8> {
    let request = Request {
        alloc_hint: 0,
        context_id: 0,
        opnum,
        object: None,
        stub_data: stub.to_vec(),
    };
    encode_vec(&Pdu::new(call_id, PduBody::Request(request)).with_flags(flags)).unwrap()
}

/// Two streaming calls and a plain one, their fragments interleaved, then a third streaming call that the client
/// orphans while it waits and a last plain one.
fn interleaved() -> Vec<Vec<u8>> {
    let middle = PfcFlags::empty();
    vec![
        request(2, OP_STREAM, PfcFlags::FIRST_FRAG, b"first..."),
        request(3, OP_STREAM, PfcFlags::FIRST_FRAG, b"second.."),
        request(4, OP_PLAIN, PfcFlags::SINGLE_FRAG, b"plain"),
        request(3, OP_STREAM, middle, b"goes on."),
        request(2, OP_STREAM, middle, b"goes on."),
        request(5, OP_STREAM, PfcFlags::FIRST_FRAG, b"orphaned"),
        request(3, OP_STREAM, PfcFlags::LAST_FRAG, b"and ends"),
        encode_vec(&Pdu::new(5, PduBody::Orphaned)).unwrap(),
        request(2, OP_STREAM, PfcFlags::LAST_FRAG, b"and ends"),
        request(6, OP_PLAIN, PfcFlags::SINGLE_FRAG, b"last"),
    ]
}

/// Adds the stub data of a response to its call's.
fn collect(responses: &mut BTreeMap<u32, Vec<u8>>, pdu: &[u8]) {
    let pdu = Pdu::decode(&mut ReadCursor::new(pdu)).unwrap();
    match &pdu.body {
        PduBody::BindAck(_) => {}
        PduBody::Response(_) => responses
            .entry(pdu.call_id)
            .or_default()
            .extend_from_slice(pdu.stub_data().unwrap()),
        other => panic!("unexpected answer: {other:?}"),
    }
}

fn expected() -> BTreeMap<u32, Vec<u8>> {
    BTreeMap::from([
        (2, b"first...goes on.and ends".to_vec()),
        (3, b"second..goes on.and ends".to_vec()),
        (4, b"plain".to_vec()),
        (6, b"last".to_vec()),
    ])
}

/// The fragments of the second call were dropped, and its service waited for them for ever.
#[tokio::test(flavor = "multi_thread")]
async fn interleaved_streaming_calls_over_a_stream() {
    let services = Services::new(vec![Arc::new(Echo)]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let mut stream = server.connect_in_memory().into_inner();
    let mut sent = bind();
    sent.extend(interleaved().concat());
    stream.write_all(&sent).await.unwrap();
    let mut responses = BTreeMap::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        while responses.len() < expected().len() {
            let mut pdu = vec![0; 16];
            stream.read_exact(&mut pdu).await.unwrap();
            pdu.resize(usize::from(u16::from_le_bytes([pdu[8], pdu[9]])), 0);
            stream.read_exact(&mut pdu[16..]).await.unwrap();
            collect(&mut responses, &pdu);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("calls without an answer"));
    assert_eq!(responses, expected());
}

/// The second call replaced the first, which was never answered.
#[test]
fn interleaved_streaming_calls_over_a_pipe() {
    let mut pipe = PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), ConnectionConfig::new(Vec::new())).open();
    pipe.write(&bind());
    let mut responses = BTreeMap::new();
    for pdu in interleaved() {
        pipe.write(&pdu);
        assert!(!pipe.is_closed());
        while let Some(message) = pipe.next_message() {
            collect(&mut responses, &message);
        }
    }
    assert_eq!(responses, expected());
}

/// A client that sends calls without end during a streaming call it does not finish is cut off.
#[test]
fn what_waits_for_a_streaming_call_is_bounded() {
    let mut pipe = PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), ConnectionConfig::new(Vec::new())).open();
    pipe.write(&bind());
    pipe.write(&request(2, OP_STREAM, PfcFlags::FIRST_FRAG, b"first..."));
    let plain = request(3, OP_PLAIN, PfcFlags::SINGLE_FRAG, &[0; 60_000]);
    for _ in 0..3000 {
        pipe.write(&plain);
    }
    assert!(pipe.is_closed(), "180 MB wait for the streaming call");
}

/// A client that never reads its answers is cut off, instead of filling the server's memory.
#[test]
fn answers_left_unread_are_bounded() {
    let mut pipe = PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), ConnectionConfig::new(Vec::new())).open();
    pipe.write(&bind());
    let plain = request(3, OP_PLAIN, PfcFlags::SINGLE_FRAG, &[0; 60_000]);
    for _ in 0..3000 {
        pipe.write(&plain);
    }
    assert!(pipe.is_closed(), "180 MB wait for the client to read");
}

/// Streams until the client leaves, then says so. Each part is more than a fragment: some of it is sent at once.
struct Endless(std::sync::Mutex<std::sync::mpsc::Sender<()>>);

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        INTERFACE
    }

    fn call(&self, _: &CallInfo<'_>, _: u16, _: &[u8]) -> Result<Vec<u8>, u32> {
        Ok(Vec::new())
    }

    fn streams(&self, _: u16) -> bool {
        true
    }

    fn call_streaming(&self, _: &CallInfo<'_>, _: u16, _: &mut StubInput, output: &mut StubOutput) -> Result<(), u32> {
        for _ in 0..3000 {
            if !output.send(vec![0; 8000]) {
                self.0.lock().unwrap().send(()).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

/// A streaming call went on when its client closed the pipe, or broke the protocol.
#[test]
fn a_streaming_call_learns_that_the_client_left() {
    for closes in [true, false] {
        let (left, told) = std::sync::mpsc::channel();
        let endless = Endless(std::sync::Mutex::new(left));
        let services = Services::new(vec![Arc::new(endless)]);
        let mut pipe = PipeEndpoint::new(services, ConnectionConfig::new(Vec::new())).open();
        pipe.write(&bind());
        pipe.write(&request(2, OP_STREAM, PfcFlags::FIRST_FRAG, b"first..."));
        if closes {
            drop(pipe);
        } else {
            // A whole PDU of 16 bytes, of version 255.
            let mut malformed = [0xFF; 16];
            malformed[8..10].copy_from_slice(&16u16.to_le_bytes());
            pipe.write(&malformed);
            assert!(pipe.is_closed());
        }
        told.recv_timeout(Duration::from_secs(5)).expect("the call is told");
    }
}

/// The same over a stream: the call went on for ever, and kept a thread, as nothing told it.
#[tokio::test(flavor = "multi_thread")]
async fn a_streaming_call_learns_that_the_client_left_its_stream() {
    let (left, told) = std::sync::mpsc::channel();
    let services = Services::new(vec![Arc::new(Endless(std::sync::Mutex::new(left)))]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let mut stream = server.connect_in_memory().into_inner();
    let mut sent = bind();
    sent.extend(request(2, OP_STREAM, PfcFlags::FIRST_FRAG, b"first..."));
    stream.write_all(&sent).await.unwrap();
    // Leaves without closing what it reads: the server learns it from its own reads, not from a failed write.
    stream.shutdown().await.unwrap();
    let told = tokio::task::spawn_blocking(move || told.recv_timeout(Duration::from_secs(5)));
    let mut rest = Vec::new();
    let reading = tokio::spawn(async move { stream.read_to_end(&mut rest).await });
    told.await.unwrap().expect("the call is told");
    reading.abort();
}

/// The client gives up on the answer of a call whose request it sent whole. The server took no notice: the call went on
/// for ever, and the next ones of the connection waited for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_streaming_call_learns_that_its_answer_is_not_wanted() {
    let (left, told) = std::sync::mpsc::channel();
    let services = Services::new(vec![Arc::new(Endless(std::sync::Mutex::new(left)))]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![INTERFACE])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    for _ in 0..3 {
        let call = rpc.start_call(&INTERFACE, OP_STREAM, None).await.unwrap();
        let mut answer = call.finish(b"").unwrap();
        let part = tokio::time::timeout(Duration::from_secs(5), answer.next()).await;
        assert!(part.expect("the call before ended").unwrap().is_some());
    }
    // Given up at once: the orphaned PDU may come before the call starts.
    let call = rpc.start_call(&INTERFACE, OP_STREAM, None).await.unwrap();
    drop(call.finish(b"").unwrap());
    tokio::task::spawn_blocking(move || {
        for _ in 0..4 {
            told.recv_timeout(Duration::from_secs(5)).expect("the call is told");
        }
    })
    .await
    .unwrap();
}
