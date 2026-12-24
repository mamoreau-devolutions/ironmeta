//! The proxy that terminates the client's association, with a client that writes its PDUs one by one: requests
//! interleaved, too many at once, cancelled or left behind, and a server that goes away.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_pdu::{AuthLevel, Bind, ContextElement, NDR20, Pdu, PduBody, PfcFlags, Request, SyntaxId, status};
use ironmsrpc_proxy::{AllowAll, Filter, Policy, ProxyError, RequestInfo, Verdict, reoriginate_to};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, StubInput, StubOutput};
use ironmsrpc_tokio::{RpcClient, StreamTransport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::task::JoinHandle;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OP_ECHO: u16 = 0;
/// Answers once the server is released.
const OP_WAIT: u16 = 1;
/// Streams its answer until the client leaves, or only its start when the request is not empty.
const OP_ENDLESS: u16 = 2;
const LONG: Duration = Duration::from_secs(20);
const SOON: Duration = Duration::from_millis(200);

#[derive(Default)]
struct Echo {
    released: AtomicBool,
}

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, _: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        while opnum == OP_WAIT && !self.released.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(stub.to_vec())
    }

    fn streams(&self, opnum: u16) -> bool {
        opnum == OP_ENDLESS
    }

    fn call_streaming(
        &self,
        _: &CallInfo<'_>,
        _: u16,
        input: &mut StubInput,
        output: &mut StubOutput,
    ) -> Result<(), u32> {
        let silent = input.any(|part| !part.is_empty());
        // Several fragments: the server and the proxy each keep the last one they have.
        output.send(vec![1; 20_000]);
        let start = std::time::Instant::now();
        while start.elapsed() < LONG
            && !self.released.load(Ordering::SeqCst)
            && (silent || output.send(vec![1; 20_000]))
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

fn start_server(echo: Arc<Echo>) -> Server {
    Server::new(Services::new(vec![echo]), ConnectionConfig::new(Vec::new()))
}

/// A client of the proxy that writes PDUs.
struct Client(DuplexStream);

impl Client {
    async fn send(&mut self, pdu: &Pdu) {
        self.0.write_all(&encode_vec(pdu).unwrap()).await.unwrap();
    }

    async fn fragment(&mut self, call_id: u32, opnum: u16, flags: PfcFlags, stub: &[u8]) {
        self.send(&fragment(call_id, opnum, flags, stub)).await;
    }

    async fn receive(&mut self) -> Pdu {
        let read = async {
            let mut header = [0; 16];
            self.0.read_exact(&mut header).await.unwrap();
            let len = usize::from(u16::from_le_bytes([header[8], header[9]]));
            let mut pdu = header.to_vec();
            pdu.resize(len, 0);
            self.0.read_exact(&mut pdu[16..]).await.unwrap();
            Pdu::decode(&mut ReadCursor::new(&pdu)).unwrap()
        };
        tokio::time::timeout(LONG, read).await.expect("an answer")
    }

    /// The stub or fault status of the next answer, and its call.
    async fn answer(&mut self) -> (u32, Result<Vec<u8>, u32>) {
        let pdu = self.receive().await;
        match pdu.body {
            PduBody::Response(_) => (pdu.call_id, Ok(pdu.stub_data().unwrap().to_vec())),
            PduBody::Fault(fault) => (pdu.call_id, Err(fault.status)),
            other => panic!("{other:?}"),
        }
    }
}

fn fragment(call_id: u32, opnum: u16, flags: PfcFlags, stub: &[u8]) -> Pdu {
    let request = Request {
        alloc_hint: 0,
        context_id: 0,
        opnum,
        object: None,
        stub_data: stub.to_vec(),
    };
    Pdu::new(call_id, PduBody::Request(request)).with_flags(flags)
}

/// A client bound through a proxy to the server what `server` connects to; the proxy's end; and how many times it connected.
async fn connect<F: Filter + Send + 'static>(
    server: impl Fn() -> StreamTransport<DuplexStream> + Send + 'static,
    mut filter: F,
) -> (Client, JoinHandle<Result<(), ProxyError>>, Arc<AtomicUsize>) {
    let (client, proxy) = tokio::io::duplex(64 * 1024);
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    let proxy = tokio::spawn(async move {
        let connect = move |_, interfaces| async move {
            count.fetch_add(1, Ordering::SeqCst);
            let binder = Binder::new(BindConfig::new(interfaces).with_ndr64(false))?;
            RpcClient::bind(server(), binder).await
        };
        let inbound = ConnectionConfig::new(Vec::new());
        reoriginate_to(StreamTransport::new(proxy), connect, inbound, &mut filter).await
    });
    let mut client = Client(client);
    let bind = Bind {
        max_xmit_frag: 5840,
        max_recv_frag: 5840,
        assoc_group_id: 0,
        contexts: vec![ContextElement {
            context_id: 0,
            abstract_syntax: ECHO,
            transfer_syntaxes: vec![NDR20],
        }],
    };
    client.send(&Pdu::new(1, PduBody::Bind(bind))).await;
    assert!(matches!(client.receive().await.body, PduBody::BindAck(_)));
    (client, proxy, connections)
}

/// Fragments of a call that came while another one streamed were lost.
#[tokio::test(flavor = "multi_thread")]
async fn interleaved_requests_come_back_whole() {
    let server = start_server(Arc::default());
    let (mut client, ..) = connect(move || server.connect_in_memory(), AllowAll).await;
    client.fragment(2, OP_ECHO, PfcFlags::FIRST_FRAG, b"a1").await;
    client.fragment(3, OP_ECHO, PfcFlags::FIRST_FRAG, b"b1").await;
    client.fragment(3, OP_ECHO, PfcFlags::empty(), b"b2").await;
    client.fragment(2, OP_ECHO, PfcFlags::LAST_FRAG, b"a2").await;
    client.fragment(3, OP_ECHO, PfcFlags::LAST_FRAG, b"b3").await;
    assert_eq!(client.answer().await, (2, Ok(b"a1a2".to_vec())));
    assert_eq!(client.answer().await, (3, Ok(b"b1b2b3".to_vec())));
}

/// Calls sent during a request that never ends were kept without a limit.
#[tokio::test(flavor = "multi_thread")]
async fn calls_during_an_endless_request_are_bounded() {
    let server = start_server(Arc::default());
    let (mut client, proxy, _) = connect(move || server.connect_in_memory(), AllowAll).await;
    client.fragment(2, OP_ECHO, PfcFlags::FIRST_FRAG, b"a1").await;
    let call = encode_vec(&fragment(3, OP_ECHO, PfcFlags::SINGLE_FRAG, &[0; 5000])).unwrap();
    // Twice the limit; the proxy ends the connection before the end, and drops the rest.
    let answer = tokio::time::timeout(Duration::from_secs(60), async {
        for _ in 0..(2 * ironmsrpc_proxy::MAX_HELD_STUB) / 5000 {
            if client.0.write_all(&call).await.is_err() {
                break;
            }
        }
        let mut answer = Vec::new();
        client.0.read_to_end(&mut answer).await.map(|_| answer)
    });
    let answer = answer.await.expect("everything was kept").unwrap();
    assert!(answer.is_empty());
    drop(client);
    assert!(proxy.await.unwrap().is_err());
}

/// The level a policy requires applies to the calls of a client that the proxy itself authenticates, or does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_requires_its_level() {
    let server = start_server(Arc::default());
    let policy = Policy::new()
        .allow_interface(ECHO)
        .require_auth_level(AuthLevel::PKT_INTEGRITY);
    let (mut client, _, connections) = connect(move || server.connect_in_memory(), policy).await;
    client.fragment(2, OP_ECHO, PfcFlags::SINGLE_FRAG, b"a").await;
    assert_eq!(client.answer().await, (2, Err(status::ERROR_ACCESS_DENIED)));
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}

/// A cancel does not take the call away: the client still waits for its answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_is_answered() {
    let server = start_server(Arc::default());
    let (mut client, ..) = connect(move || server.connect_in_memory(), AllowAll).await;
    client.fragment(2, OP_ECHO, PfcFlags::FIRST_FRAG, b"a1").await;
    client.send(&Pdu::new(2, PduBody::CoCancel)).await;
    client.fragment(2, OP_ECHO, PfcFlags::LAST_FRAG, b"a2").await;
    assert_eq!(client.answer().await, (2, Ok(b"a1a2".to_vec())));
}

/// The connection to the server ends while the client sends a request: the proxy waited for a fragment after the
/// last one, and answered nothing any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_lost_during_a_request_faults_it() {
    let server = start_server(Arc::default());
    let (client_end, mut near) = tokio::io::duplex(1024);
    let forwarder = tokio::spawn(async move {
        let mut far = server.connect_in_memory().into_inner();
        let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
    });
    // The only connection: another one ends at once.
    let client_end = Mutex::new(Some(client_end));
    let connect_once = move || {
        let stream = client_end.lock().unwrap().take();
        StreamTransport::new(stream.unwrap_or_else(|| tokio::io::duplex(1).0))
    };
    let (mut client, _, connections) = connect(connect_once, AllowAll).await;
    client.fragment(2, OP_ECHO, PfcFlags::FIRST_FRAG, b"a1").await;
    tokio::time::timeout(LONG, async {
        while connections.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the proxy connects");
    tokio::time::sleep(SOON).await;
    forwarder.abort();
    tokio::time::sleep(SOON).await;
    // Enough to reach the socket, and time for its error to come back: the request itself fails, not the response.
    for _ in 0..8 {
        client.fragment(2, OP_ECHO, PfcFlags::empty(), &[0; 5000]).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    client.fragment(2, OP_ECHO, PfcFlags::LAST_FRAG, b"a3").await;
    let (call_id, result) = client.answer().await;
    assert_eq!((call_id, result.is_err()), (2, true));
    client.fragment(3, OP_ECHO, PfcFlags::SINGLE_FRAG, b"b").await;
    let (call_id, result) = client.answer().await;
    assert_eq!((call_id, result.is_err()), (3, true));
}

/// A client that leaves during a call takes the proxy, and its connection to the server, with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_ends_its_call() {
    let echo = Arc::new(Echo::default());
    let server = start_server(Arc::clone(&echo));
    let (mut client, proxy, connections) = connect(move || server.connect_in_memory(), AllowAll).await;
    client.fragment(2, OP_WAIT, PfcFlags::SINGLE_FRAG, b"a").await;
    while connections.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(SOON).await;
    drop(client);
    let ended = tokio::time::timeout(Duration::from_secs(5), proxy).await;
    echo.released.store(true, Ordering::SeqCst);
    assert!(ended.is_ok(), "the proxy waits for the server");
}

/// The client gives up on the answer of a call whose request it sent whole. The proxy took no notice: the call went on for
/// ever, and the next ones waited for it.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_is_not_wanted_ends() {
    let server = start_server(Arc::default());
    let (mut client, ..) = connect(move || server.connect_in_memory(), AllowAll).await;
    client.fragment(2, OP_ENDLESS, PfcFlags::SINGLE_FRAG, b"").await;
    assert!(matches!(client.answer().await, (2, Ok(_))));
    client.send(&Pdu::new(2, PduBody::Orphaned)).await;
    client.fragment(3, OP_ECHO, PfcFlags::SINGLE_FRAG, b"next").await;
    let next = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let answer = client.answer().await;
            if answer.0 == 3 {
                break answer.1;
            }
        }
    });
    assert_eq!(next.await.expect("the call ended"), Ok(b"next".to_vec()));
}

/// Denies all but [`OP_ENDLESS`], and leaves its stub to stream.
struct StreamsOnly;

impl Filter for StreamsOnly {
    fn on_request(&mut self, request: &RequestInfo, _: Option<&[u8]>) -> Verdict {
        if request.opnum == OP_ENDLESS {
            Verdict::Allow
        } else {
            Verdict::deny()
        }
    }
}

/// The same when the server has nothing more to say: the proxy denies the next call meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_answer_that_is_not_wanted_ends() {
    let echo = Arc::new(Echo::default());
    let server = start_server(Arc::clone(&echo));
    let (mut client, ..) = connect(move || server.connect_in_memory(), StreamsOnly).await;
    client.fragment(2, OP_ENDLESS, PfcFlags::SINGLE_FRAG, b"silent").await;
    assert!(matches!(client.answer().await, (2, Ok(_))));
    client.send(&Pdu::new(2, PduBody::Orphaned)).await;
    client.fragment(3, OP_WAIT, PfcFlags::SINGLE_FRAG, b"").await;
    let next = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let answer = client.answer().await;
            if answer.0 == 3 {
                break answer.1;
            }
        }
    });
    let next = next.await;
    echo.released.store(true, Ordering::SeqCst);
    assert_eq!(next.expect("the call ended"), Err(status::ERROR_ACCESS_DENIED));
}

/// Allows [`OP_WAIT`] only, once it has seen its stub.
struct WholeRequests;

impl Filter for WholeRequests {
    fn wants_stub(&mut self, _: &RequestInfo) -> bool {
        true
    }

    fn on_request(&mut self, request: &RequestInfo, _: Option<&[u8]>) -> Verdict {
        if request.opnum == OP_WAIT {
            Verdict::Allow
        } else {
            Verdict::deny()
        }
    }
}

/// The same for a call whose request the filter wanted whole, which the server does not answer at all.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_never_comes_is_not_waited_for() {
    let echo = Arc::new(Echo::default());
    let server = start_server(Arc::clone(&echo));
    let (mut client, _, connections) = connect(move || server.connect_in_memory(), WholeRequests).await;
    client.fragment(2, OP_WAIT, PfcFlags::SINGLE_FRAG, b"a").await;
    while connections.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(SOON).await;
    client.send(&Pdu::new(2, PduBody::Orphaned)).await;
    client.fragment(3, OP_ECHO, PfcFlags::SINGLE_FRAG, b"next").await;
    let next = tokio::time::timeout(Duration::from_secs(5), client.answer()).await;
    echo.released.store(true, Ordering::SeqCst);
    assert_eq!(
        next.expect("the next call is not held up"),
        (3, Err(status::ERROR_ACCESS_DENIED))
    );
}
