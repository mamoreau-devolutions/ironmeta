//! What one side wrote last goes through the relay to the other one, which may be behind.
//!
//! The tests with sockets are about them: one that is closed before it read everything, or that gets something
//! afterwards, resets the connection, and drops what is still on its way. A connection in memory does not.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use ironmsrpc_core::{Decode, ReadCursor, encode_vec};
use ironmsrpc_pdu::{Bind, Pdu, PduBody, Response};
use ironmsrpc_proxy::{BindInfo, Filter, Relay, relay};
use ironmsrpc_server::{ConnectionConfig, Server, Services};
use ironmsrpc_tokio::StreamTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Far more than a test takes, on a loaded machine too.
const LIMIT: Duration = Duration::from_secs(180);

struct Everything;

impl Filter for Everything {
    fn on_bind(&mut self, _bind: &BindInfo) -> bool {
        true
    }
}

/// A PDU that a client may send at any time, and which needs no answer.
fn orphaned() -> Vec<u8> {
    encode_vec(&Pdu::new(7, PduBody::Orphaned)).unwrap()
}

/// One that a server may: the answer of a call that the relay does not know.
fn response() -> Vec<u8> {
    let response = Response {
        alloc_hint: 0,
        context_id: 0,
        cancel_count: 0,
        stub_data: vec![5; 4000],
    };
    encode_vec(&Pdu::new(7, PduBody::Response(response))).unwrap()
}

/// The two ends of a connection.
async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connecting = TcpStream::connect(listener.local_addr().unwrap());
    let (client, accepted) = tokio::join!(connecting, listener.accept());
    (client.unwrap(), accepted.unwrap().0)
}

/// Writes 900,000 bytes of `last`, and leaves as a program that ends does. Its peer, behind a relay, goes on sending `noise`
/// and reads late. How many of the bytes do not arrive.
async fn lost(is_client: bool, last: Vec<u8>, noise: Vec<u8>) -> usize {
    let ((client, near), (far, server)) = tokio::join!(sockets(), sockets());
    tokio::spawn(relay(
        StreamTransport::new(near),
        StreamTransport::new(far),
        Relay::new(Everything),
    ));
    let (mut leaving, staying) = if is_client { (client, server) } else { (server, client) };
    let (mut reading, mut writing) = staying.into_split();
    let talking = async move {
        while writing.write_all(&noise).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        core::future::pending::<()>().await;
    };
    let count = 900_000 / last.len();
    let reading = async move {
        let mut buffer = vec![0; 16 * 1024];
        let mut total = 0;
        loop {
            // Behind, but never for long: the relay gives up a side that takes nothing.
            tokio::time::sleep(Duration::from_millis(20)).await;
            match reading.read(&mut buffer).await {
                Ok(0) | Err(_) => return total,
                Ok(n) => total += n,
            }
        }
    };
    // It closes its side once it read everything.
    let reader = tokio::spawn(async move {
        tokio::select! {
            total = reading => total,
            () = talking => 0,
        }
    });
    let bytes = last.repeat(count);
    let (mut from_peer, mut to_peer) = leaving.split();
    to_peer.write_all(&bytes).await.unwrap();
    to_peer.shutdown().await.unwrap();
    let mut sink = tokio::io::sink();
    let ending = async { tokio::join!(tokio::io::copy(&mut from_peer, &mut sink), reader).1 };
    let total = tokio::time::timeout(LIMIT, ending)
        .await
        .expect("the relay ends")
        .unwrap();
    assert!(total <= bytes.len());
    bytes.len() - total
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_is_behind_gets_all_of_a_server_that_leaves() {
    assert_eq!(lost(false, response(), orphaned()).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_behind_gets_all_of_a_client_that_leaves() {
    assert_eq!(lost(true, orphaned(), response()).await, 0);
}

/// What a server or a terminating proxy answered last, before it ends the connection of a client that goes on sending and
/// reads late: the refusal of a bind, or the answer to one before the client broke the protocol.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_gets_the_last_answer() {
    let bind = |max: u16| {
        let bind = Bind {
            max_xmit_frag: max,
            max_recv_frag: max,
            assoc_group_id: 0,
            contexts: Vec::new(),
        };
        encode_vec(&Pdu::new(1, PduBody::Bind(bind))).unwrap()
    };
    for (request, is_refused) in [(bind(100), true), (bind(5840).repeat(2), false)] {
        for is_proxy in [false, true] {
            let (client, server) = sockets().await;
            tokio::spawn(async move {
                let config = ConnectionConfig::new(Vec::new());
                if is_proxy {
                    let (upstream, _server) = tokio::io::duplex(1024);
                    let binder = |_: &[_]| Err(ironmsrpc_tokio::Error::Closed);
                    let filter = &mut Everything;
                    let _ = ironmsrpc_proxy::reoriginate_streams(server, upstream, binder, config, filter).await;
                } else {
                    let _ = Server::new(Services::new(Vec::new()), config)
                        .serve_stream(server)
                        .await;
                }
            });
            let (mut reading, mut writing) = client.into_split();
            writing.write_all(&request).await.unwrap();
            let talking = tokio::spawn(async move {
                while writing.write_all(&orphaned()).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut answer = Vec::new();
            let read = tokio::time::timeout(LIMIT, reading.read_to_end(&mut answer)).await;
            read.expect("the connection ends")
                .expect("a connection that is not reset");
            talking.abort();
            let answer = Pdu::decode(&mut ReadCursor::new(&answer)).unwrap();
            assert_eq!(matches!(answer.body, PduBody::BindNak(_)), is_refused, "{answer:?}");
        }
    }
}

type Relaying = JoinHandle<bool>;

/// A relay between a client and a server in memory.
fn in_memory() -> (DuplexStream, DuplexStream, Relaying) {
    let (client, near) = tokio::io::duplex(1024);
    let (far, server) = tokio::io::duplex(1024);
    let relaying = tokio::spawn(async move {
        relay(
            StreamTransport::new(near),
            StreamTransport::new(far),
            Relay::new(Everything),
        )
        .await
        .is_ok()
    });
    (client, server, relaying)
}

/// A client that ends its sending half still gets what the server answers.
#[tokio::test(start_paused = true)]
async fn the_answers_to_a_client_that_sends_nothing_more() {
    let (mut client, mut server, relaying) = in_memory();
    client.write_all(&orphaned()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut request = Vec::new();
    server.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, orphaned());
    let answers = tokio::spawn(async move {
        // Longer than the relay waits for one, in all.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            server.write_all(&response()).await.unwrap();
        }
    });
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, response().repeat(5));
    answers.await.unwrap();
    assert!(relaying.await.unwrap());
}

/// A side that does not close does not hold the relay, nor one that goes on sending to nobody.
#[tokio::test(start_paused = true)]
async fn a_side_that_stays_is_given_up() {
    for (talks, longest) in [(false, 6), (true, 31)] {
        let (client, server, relaying) = in_memory();
        let start = tokio::time::Instant::now();
        drop(server);
        let (_reading, mut writing) = tokio::io::split(client);
        let noise = tokio::spawn(async move {
            while !talks || writing.write_all(&orphaned()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        assert!(relaying.await.unwrap());
        let taken = start.elapsed();
        assert!(taken < Duration::from_secs(longest), "{taken:?}");
        noise.abort();
    }
}
