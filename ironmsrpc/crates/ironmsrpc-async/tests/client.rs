//! The runtime-agnostic client against the test server of ironmsrpc-server: directly over TCP, and through an
//! in-process stand-in for Devolutions Gateway's `/jet/fwd/tcp` WebSocket route, as a browser client goes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use core::future::Future;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use common::{Compat, WsClient, start_gateway};
use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, SspiProvider};
use ironmsrpc_async::{AsyncRpcClient, Error, epm};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, MIN_MAX_FRAG, SyntaxId, status};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use tokio::net::TcpStream;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OTHER: SyntaxId = SyntaxId::new(Uuid::new(0x8765_4321, 0x0FED, 0xCBA9, [8, 7, 6, 5, 4, 3, 2, 1]), 2, 0);
const OP_ECHO: u16 = 0;
const OP_WHOAMI: u16 = 1;
const OP_FAIL: u16 = 2;
/// Echoes once the test lets it ([`open_gate`]).
const OP_GATED: u16 = 3;
const FAILURE: u32 = 0x0000_4321;

/// The calls of `OP_GATED` that may answer, by the number that starts their stub.
static OPENED: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());
static OPENING: Condvar = Condvar::new();

/// `stub` with a new number at its start, and that number: `OP_GATED` echoes it once [`open_gate`] is given the
/// number. A call abandoned before that is abandoned before its answer, however the threads are scheduled.
fn gated(stub: &[u8]) -> (u32, Vec<u8>) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    (number, [&number.to_le_bytes()[..], stub].concat())
}

fn open_gate(number: u32) {
    OPENED.lock().unwrap().insert(number);
    OPENING.notify_all();
}

fn wait_for_gate(stub: &[u8]) {
    let number = u32::from_le_bytes(stub[..4].try_into().unwrap());
    // Bounded, so that a test that failed before opening it does not keep the server.
    let (_opened, waited) = OPENING
        .wait_timeout_while(OPENED.lock().unwrap(), Duration::from_secs(30), |opened| {
            !opened.remove(&number)
        })
        .unwrap();
    assert!(!waited.timed_out(), "call {number} was never let go");
}

struct Echo(SyntaxId);

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        self.0
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            OP_ECHO => Ok(stub.to_vec()),
            OP_WHOAMI => Ok(call.client.unwrap_or_default().as_bytes().to_vec()),
            OP_FAIL => Err(FAILURE),
            OP_GATED => {
                wait_for_gate(stub);
                Ok(stub.to_vec())
            }
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

async fn start_server() -> SocketAddr {
    let mapper = EndpointMapper::new().with_endpoint(ECHO, Endpoint::Tcp(Ipv4Addr::LOCALHOST, 4242));
    let services = Services::new(vec![Arc::new(mapper), Arc::new(Echo(ECHO)), Arc::new(Echo(OTHER))]);
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    Server::new(services, config).spawn_local().await.unwrap().0
}

fn binder(level: AuthLevel, interfaces: Vec<SyntaxId>) -> Binder {
    let mut config = BindConfig::new(interfaces).with_auth_level(level);
    config.max_xmit_frag = MIN_MAX_FRAG;
    config.max_recv_frag = MIN_MAX_FRAG;
    if level == AuthLevel::NONE {
        return Binder::new(config).unwrap();
    }
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let provider = SspiProvider::new(
        &credentials,
        "host/testserver",
        Arc::new(ironmsrpc_async::connector::KdcClient),
    )
    .unwrap();
    Binder::with_security(config, Box::new(provider)).unwrap()
}

/// What every transport goes through: the levels, fragments both ways, alter_context, faults, the endpoint mapper.
async fn exercise<S>(connect: impl AsyncFn() -> S)
where
    S: futures_util::io::AsyncRead + futures_util::io::AsyncWrite + Unpin,
{
    for level in [AuthLevel::NONE, AuthLevel::PKT_INTEGRITY, AuthLevel::PKT_PRIVACY] {
        let mut rpc = AsyncRpcClient::bind(connect().await, binder(level, vec![ECHO]), None)
            .await
            .unwrap_or_else(|e| panic!("{level:?}: {e}"));
        assert_eq!(rpc.association().auth_level(), level);
        let big: Vec<u8> = (0..60_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big, "{level:?}");
        let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
        let expected: &[u8] = if level == AuthLevel::NONE {
            b""
        } else {
            b"example\\alice"
        };
        assert_eq!(whoami.to_ascii_lowercase(), expected);
        rpc.alter_context(OTHER, true).await.unwrap();
        // Four bytes: the alignment padding before a verification trailer would stay in the echo.
        assert_eq!(rpc.call(&OTHER, OP_ECHO, None, b"othr").await.unwrap(), b"othr");
        assert!(matches!(
            rpc.call(&ECHO, OP_FAIL, None, b"").await,
            Err(Error::Fault { status: FAILURE, .. })
        ));
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"after").await.unwrap(), b"after");

        // A streaming call: the request in pieces, the response fragment by fragment.
        let mut call = rpc.start_call(&ECHO, OP_ECHO, None).await.unwrap();
        for piece in big.chunks(7000) {
            call.send(piece).await.unwrap();
        }
        let mut response = call.finish(b"tail").await.unwrap();
        let mut streamed = Vec::new();
        let mut parts = 0;
        while let Some(part) = response.next().await.unwrap() {
            streamed.extend_from_slice(&part);
            parts += 1;
        }
        assert!(parts > 10, "{level:?}: {parts} response fragments");
        assert_eq!(streamed.len(), big.len() + 4);
        assert_eq!(&streamed[..big.len()], &big[..]);
        // Dropped halfway through the request, then through the response: the next call goes on.
        {
            let mut call = rpc.start_call(&ECHO, OP_ECHO, None).await.unwrap();
            call.send(&big).await.unwrap();
        }
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"one").await.unwrap(), b"one");
        {
            let call = rpc.start_call(&ECHO, OP_ECHO, None).await.unwrap();
            let mut response = call.finish(&big).await.unwrap();
            response.next().await.unwrap().unwrap();
        }
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"two").await.unwrap(), b"two");
        let fault = rpc
            .start_call(&ECHO, OP_FAIL, None)
            .await
            .unwrap()
            .finish(b"")
            .await
            .unwrap();
        assert!(matches!(
            fault.collect().await,
            Err(Error::Fault { status: FAILURE, .. })
        ));

        // Abandoned calls leave the stream in step: dropped at their first poll (before their answer, maybe
        // before the end of their request), or after a millisecond (maybe in the middle of a PDU of the answer).
        for _ in 0..3 {
            let (number, stub) = gated(&big);
            assert!(poll_once(rpc.call(&ECHO, OP_GATED, None, &stub)).await.is_none());
            open_gate(number);
            assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"next").await.unwrap(), b"next");
            let _ = tokio::time::timeout(Duration::from_millis(1), rpc.call(&ECHO, OP_ECHO, None, &big)).await;
            assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"then").await.unwrap(), b"then");
        }
        assert_eq!(rpc.association().outstanding_calls(), 0);
        rpc.close().await.unwrap();
    }
    let mut rpc = AsyncRpcClient::bind(connect().await, binder(AuthLevel::NONE, vec![epm::EPM]), None)
        .await
        .unwrap();
    assert_eq!(epm::map_tcp(&mut rpc, ECHO).await.unwrap(), 4242);
    assert!(matches!(
        epm::map_tcp(&mut rpc, OTHER).await,
        Err(Error::EndpointNotFound)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn over_tcp() {
    let server = start_server().await;
    exercise(async || Compat(TcpStream::connect(server).await.unwrap())).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn through_a_gateway_websocket() {
    let server = start_server().await;
    // Messages of 7 bytes towards the client: PDUs span many of them, headers included.
    let (gateway, stats) = start_gateway(server, 7).await;
    exercise(async || {
        WsClient::connect(gateway, "/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=test")
            .await
            .unwrap()
    })
    .await;
    assert_eq!(stats.sessions.load(Ordering::SeqCst), 4);
    assert!(stats.messages_in.load(Ordering::SeqCst) > 20);
    // Without a token, the upgrade is refused.
    assert!(WsClient::connect(gateway, "/jet/fwd/tcp/1").await.is_err());
}

/// Polls `future` once and drops it: `None` if it was not done.
async fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = core::pin::pin!(future);
    core::future::poll_fn(|cx| {
        core::task::Poll::Ready(match future.as_mut().poll(cx) {
            core::task::Poll::Ready(output) => Some(output),
            core::task::Poll::Pending => None,
        })
    })
    .await
}
