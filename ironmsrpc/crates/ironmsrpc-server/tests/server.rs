//! The ironmsrpc-tokio client against the test server: binds with and without authentication (NTLM, SPNEGO)
//! at each level, fragmentation both ways, alter_context, the endpoint mapper, concurrent calls and failures,
//! over a byte stream and RPC over HTTP, in memory but for the listeners.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::future::Future;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use ironmsrpc_connector::{
    AuthPackage, BindConfig, Binder, ConnectorResult, Credentials, ProtectedPdu, SecurityProvider, SecurityToken,
    SspiBackend, SspiProvider,
};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::verification::{CLIENT_SUPPORT_HEADER_SIGNING, Header2};
use ironmsrpc_pdu::{AuthLevel, AuthType, MIN_MAX_FRAG, NDR64, SyntaxId, VerificationTrailer, status};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::http::{HttpChannels, HttpTransport, RpcProxyChannels};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, epm, sspi_binder};
use tokio::io::DuplexStream;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OTHER: SyntaxId = SyntaxId::new(Uuid::new(0x8765_4321, 0x0FED, 0xCBA9, [8, 7, 6, 5, 4, 3, 2, 1]), 2, 0);
const UNKNOWN: SyntaxId = SyntaxId::new(Uuid::new(1, 2, 3, [4; 8]), 1, 0);

const OP_ECHO: u16 = 0;
const OP_WHOAMI: u16 = 1;
const OP_FAIL: u16 = 2;
const OP_SYNTAX: u16 = 3;
const OP_VERIFIED: u16 = 4;
/// Echoes once the test lets it ([`open_gate`]).
const OP_GATED: u16 = 5;
/// `void Scale([in] long factor, [in] pipe long values, [out] pipe long scaled, [out] long count)`.
const OP_PIPE: u16 = 6;
/// Answers with as many bytes as asked for.
const OP_DOWNLOAD: u16 = 7;
const FAILURE: u32 = 0x0000_1234;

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

/// Echoes stubs, names the client, fails on demand.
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
            OP_SYNTAX => Ok(vec![u8::from(call.syntax == NdrSyntax::Ndr64), call.auth_level.0]),
            OP_VERIFIED => Ok(vec![u8::from(call.verified)]),
            OP_PIPE => scale(call.syntax, stub).map_err(|_| status::NCA_S_FAULT_INVALID_BOUND),
            OP_GATED => {
                wait_for_gate(stub);
                Ok(stub.to_vec())
            }
            OP_DOWNLOAD => Ok(vec![
                7;
                usize::try_from(u32::from_le_bytes(stub.try_into().unwrap()))
                    .unwrap()
            ]),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }

    fn streams(&self, opnum: u16) -> bool {
        opnum == OP_PIPE
    }

    /// `Scale`, streamed: each chunk of the `[in]` pipe is scaled and sent back as soon as it is decoded.
    fn call_streaming(
        &self,
        call: &CallInfo<'_>,
        _opnum: u16,
        input: &mut ironmsrpc_server::StubInput,
        output: &mut ironmsrpc_server::StubOutput,
    ) -> Result<(), u32> {
        use ironmsrpc_ndr::{NdrEncoder, PipeRead, StreamDecoder};
        let fault = |_| status::NCA_S_FAULT_INVALID_BOUND;
        let mut d = StreamDecoder::new(call.syntax);
        let factor = loop {
            if let Some(factor) = d.read_value::<u32>().map_err(fault)? {
                break factor;
            }
            d.feed(&input.next().ok_or(status::NCA_S_FAULT_INVALID_BOUND)?)
                .map_err(fault)?;
        };
        let mut e = NdrEncoder::new(call.syntax);
        let mut count = 0_u32;
        loop {
            match d.read_pipe_chunk::<u32>().map_err(fault)? {
                PipeRead::NeedMore => match input.next() {
                    Some(part) => d.feed(&part).map_err(fault)?,
                    None => return Err(status::NCA_S_FAULT_INVALID_BOUND),
                },
                PipeRead::Chunk(chunk) => {
                    let scaled: Vec<u32> = chunk.iter().map(|v| v.wrapping_mul(factor)).collect();
                    count += u32::try_from(scaled.len()).unwrap();
                    e.write_pipe_chunk(&scaled).unwrap();
                    if !input.request_complete() {
                        RESPONDED_EARLY.store(true, Ordering::Relaxed);
                    }
                    if !output.send(e.take_written()) {
                        return Ok(());
                    }
                }
                PipeRead::End => break,
            }
        }
        e.write_pipe_end::<u32>().unwrap();
        e.write_value(&count).unwrap();
        output.send(e.into_inner());
        Ok(())
    }
}

/// The streamed `Scale` sent part of its response before the end of its request.
static RESPONDED_EARLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The port that the endpoint mapper names. Nothing listens on it: the tests connect in memory.
const MAPPED_PORT: u16 = 49_152;

fn start(config: ConnectionConfig) -> Server {
    let mapper = EndpointMapper::new()
        .with_endpoint(ECHO, Endpoint::Tcp(Ipv4Addr::LOCALHOST, MAPPED_PORT))
        .with_endpoint(
            ECHO,
            Endpoint::Pipe {
                pipe: String::from("\\PIPE\\echo"),
                host: String::from("\\\\TEST"),
            },
        );
    let services = Services::new(vec![Arc::new(mapper), Arc::new(Echo(ECHO)), Arc::new(Echo(OTHER))]);
    Server::new(services, config)
}

/// `Scale`: multiplies the elements of the `[in]` pipe, sent back in chunks of 1000.
fn scale(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, ironmsrpc_ndr::DecodeError> {
    let mut d = ironmsrpc_ndr::NdrDecoder::new(syntax, stub);
    let factor: u32 = d.read_value()?;
    let values: ironmsrpc_ndr::Pipe<u32> = d.read_value()?;
    let scaled: Vec<u32> = values.into_items().iter().map(|v| v.wrapping_mul(factor)).collect();
    let mut e = ironmsrpc_ndr::NdrEncoder::new(syntax);
    for chunk in scaled.chunks(1000) {
        e.write_pipe_chunk(chunk).unwrap();
    }
    e.write_pipe_end::<u32>().unwrap();
    e.write_value(&u32::try_from(scaled.len()).unwrap()).unwrap();
    Ok(e.into_inner())
}

fn authenticator() -> Arc<SspiAuthenticator> {
    Arc::new(SspiAuthenticator::new(
        "TESTSERVER",
        vec![
            User::new("alice", "EXAMPLE", "Passw0rd!"),
            User::new("bob", "EXAMPLE", "S3cret!"),
        ],
    ))
}

fn credentials(package: AuthPackage, password: &str) -> Credentials {
    let mut credentials = Credentials::new("EXAMPLE\\alice", password);
    credentials.package = package;
    credentials
}

/// sspi-rs, and Windows' own SSPI where there is one.
fn libraries() -> Vec<SspiBackend> {
    let mut libraries = vec![SspiBackend::Portable];
    libraries.extend(SspiBackend::system_available().then_some(SspiBackend::System));
    libraries
}

async fn connect(server: &Server, binder: Binder) -> Result<RpcClient<StreamTransport<DuplexStream>>, Error> {
    RpcClient::bind(server.connect_in_memory(), binder).await
}

/// Whether the machine dropped a loopback connection: a connect that timed out, or a connection reset.
fn dropped(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::ConnectionReset
    )
}

/// Connects again when the machine dropped the connection. A loaded Windows machine was seen to drop every
/// loopback connection for about 20 s (other processes' too): that says nothing of the code under test.
async fn retry_dropped<T>(connect: impl AsyncFn() -> Result<T, Error>) -> Result<T, Error> {
    for _ in 0..2 {
        match connect().await {
            Err(Error::Io(error)) if dropped(&error) => tracing::warn!(%error, "connecting again"),
            result => return result,
        }
    }
    connect().await
}

fn authenticated(config: BindConfig, package: AuthPackage, password: &str) -> Binder {
    sspi_binder(config, &credentials(package, password), "host/testserver").unwrap()
}

#[tokio::test]
async fn unauthenticated_calls_and_the_endpoint_mapper() {
    let server = start(ConnectionConfig::new(Vec::new()));
    let rpc = connect(&server, Binder::new(BindConfig::new(vec![ECHO, epm::EPM])).unwrap())
        .await
        .unwrap();
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"hello").await.unwrap(), b"hello");
    assert_eq!(rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap(), b"");
    // NDR64 is preferred when both sides support it.
    assert_eq!(
        rpc.call(&ECHO, OP_SYNTAX, None, b"").await.unwrap(),
        [1, AuthLevel::NONE.0]
    );
    assert!(matches!(
        rpc.call(&ECHO, OP_FAIL, None, b"").await,
        Err(Error::Fault { status: FAILURE, .. })
    ));
    assert!(matches!(
        rpc.call(&ECHO, 99, None, b"").await,
        Err(Error::Fault {
            status: status::NCA_S_OP_RNG_ERROR,
            ..
        })
    ));
    // ept_map: the TCP endpoint the mapper registered, and none for an unknown interface.
    let port = epm::map_tcp_with(&rpc, ECHO).await.unwrap();
    assert_ne!(port, 0);
    assert!(matches!(
        epm::map_tcp_with(&rpc, UNKNOWN).await,
        Err(Error::EndpointNotFound)
    ));
    rpc.close().await.unwrap();
}

#[tokio::test]
async fn alter_context_and_transfer_syntaxes() {
    let server = start(ConnectionConfig::new(Vec::new()));
    let rpc = connect(
        &server,
        Binder::new(BindConfig::new(vec![ECHO]).with_ndr64(false)).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(rpc.context(&ECHO).unwrap().syntax, NdrSyntax::Ndr20);
    assert_eq!(rpc.call(&ECHO, OP_SYNTAX, None, b"").await.unwrap()[0], 0);
    // A second interface on the association, in NDR64.
    let other = rpc.alter_context(OTHER, true).await.unwrap();
    assert_eq!(other.syntax, NdrSyntax::Ndr64);
    assert_eq!(rpc.call(&OTHER, OP_SYNTAX, None, b"").await.unwrap()[0], 1);
    assert_eq!(rpc.call(&OTHER, OP_ECHO, None, b"x").await.unwrap(), b"x");
    // An interface the server does not have.
    assert!(rpc.alter_context(UNKNOWN, true).await.is_err());
    assert!(matches!(
        rpc.call(&UNKNOWN, OP_ECHO, None, b"").await,
        Err(Error::InterfaceNotBound)
    ));
    // The first interface still works.
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"y").await.unwrap(), b"y");
}

async fn authenticated_round_trip(package: AuthPackage, level: AuthLevel) {
    for library in libraries() {
        for header_signing in [true, false] {
            round_trip_with(library, package, level, header_signing).await;
        }
    }
}

async fn round_trip_with(library: SspiBackend, package: AuthPackage, level: AuthLevel, header_signing: bool) {
    let server = start(ConnectionConfig::new(Vec::new()).with_authenticator(authenticator()));
    // Small fragments both ways: the stubs below span many of them.
    let mut config = BindConfig::new(vec![ECHO, OTHER]).with_auth_level(level);
    config.max_xmit_frag = MIN_MAX_FRAG;
    config.max_recv_frag = MIN_MAX_FRAG;
    config.header_signing = header_signing;
    // Without header signing, each request would have one, and the raw stubs its padding.
    config.verification_trailer = header_signing;
    let credentials = credentials(package, "Passw0rd!").with_backend(library);
    let rpc = connect(&server, sspi_binder(config, &credentials, "host/testserver").unwrap())
        .await
        .unwrap_or_else(|e| panic!("{library:?} {package:?} at {level:?}: {e}"));
    assert_eq!(rpc.association().auth_level(), level);
    let whoami = rpc.call(&ECHO, OP_WHOAMI, None, b"").await.unwrap();
    assert_eq!(
        String::from_utf8(whoami).unwrap().to_ascii_lowercase(),
        "example\\alice"
    );
    assert_eq!(rpc.call(&ECHO, OP_SYNTAX, None, b"").await.unwrap()[1], level.0);
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big);
    // The second interface, bound by an alter_context after the authentication. The verification trailer of its
    // first request is removed (the stub is 4 bytes long, so no alignment padding comes before it).
    assert_eq!(rpc.call(&OTHER, OP_ECHO, None, b"othr").await.unwrap(), b"othr");
    // Concurrent calls, each with its own sequence numbers.
    let stubs: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 3000 + usize::from(i)]).collect();
    let calls = stubs.iter().map(|stub| rpc.call(&ECHO, OP_ECHO, None, stub));
    for (result, stub) in futures_join_all(calls).await.into_iter().zip(&stubs) {
        assert_eq!(&result.unwrap(), stub);
    }
    // Faults on a protected association.
    assert!(matches!(
        rpc.call(&ECHO, OP_FAIL, None, b"").await,
        Err(Error::Fault { status: FAILURE, .. })
    ));
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"after").await.unwrap(), b"after");
    rpc.close().await.unwrap();
}

/// Runs the futures concurrently on this task, in order.
async fn futures_join_all<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let handles: Vec<_> = futures.map(Box::pin).collect();
    let mut outputs = Vec::with_capacity(handles.len());
    let mut pending: Vec<_> = handles.into_iter().map(Some).collect();
    let mut results: Vec<Option<F::Output>> = (0..pending.len()).map(|_| None).collect();
    core::future::poll_fn(|cx| {
        let mut done = true;
        for (slot, result) in pending.iter_mut().zip(results.iter_mut()) {
            if let Some(future) = slot {
                match future.as_mut().poll(cx) {
                    core::task::Poll::Ready(output) => {
                        *result = Some(output);
                        *slot = None;
                    }
                    core::task::Poll::Pending => done = false,
                }
            }
        }
        if done {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
    outputs.extend(results.into_iter().map(Option::unwrap));
    outputs
}

#[tokio::test(flavor = "multi_thread")]
async fn ntlm_connect() {
    authenticated_round_trip(AuthPackage::Ntlm, AuthLevel::CONNECT).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ntlm_integrity() {
    authenticated_round_trip(AuthPackage::Ntlm, AuthLevel::PKT_INTEGRITY).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ntlm_privacy() {
    authenticated_round_trip(AuthPackage::Ntlm, AuthLevel::PKT_PRIVACY).await;
}

/// SPNEGO over NTLM, signed only.
#[tokio::test(flavor = "multi_thread")]
async fn spnego_integrity() {
    authenticated_round_trip(AuthPackage::Negotiate, AuthLevel::PKT_INTEGRITY).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn spnego_privacy() {
    authenticated_round_trip(AuthPackage::Negotiate, AuthLevel::PKT_PRIVACY).await;
}

/// The library that the credentials ask for refuses what it cannot do: nothing is sent with the other one.
#[tokio::test]
async fn a_library_that_cannot_do_it_is_an_error() {
    let refusal = |credentials: Credentials| {
        let refused = sspi_binder(BindConfig::new(vec![ECHO]), &credentials, "host/testserver");
        refused.expect_err("an error").to_string()
    };
    let system = credentials(AuthPackage::Negotiate, "Passw0rd!").with_backend(SspiBackend::System);
    let with_kdc = refusal(system.clone().with_kdc_url("tcp://dc.example.com:88"));
    if SspiBackend::system_available() {
        assert!(with_kdc.contains("finds the KDC by itself"), "{with_kdc}");
    } else {
        assert!(refusal(system).contains("only Windows has one"));
    }
    assert!(refusal(Credentials::new("", "")).contains("needs a user name"));
}

/// Whether each call carried a verification trailer that the server checked.
async fn verified_calls(level: AuthLevel, header_signing: bool) -> Vec<bool> {
    let server = start(ConnectionConfig::new(Vec::new()).with_authenticator(authenticator()));
    let config = BindConfig {
        header_signing,
        ..BindConfig::new(vec![ECHO, OTHER]).with_auth_level(level)
    };
    let rpc = connect(&server, authenticated(config, AuthPackage::Ntlm, "Passw0rd!"))
        .await
        .unwrap();
    let mut verified = Vec::new();
    for interface in [ECHO, ECHO, OTHER, OTHER] {
        let answer = rpc.call(&interface, OP_VERIFIED, None, b"").await.unwrap();
        verified.push(answer == [1]);
    }
    verified
}

#[tokio::test(flavor = "multi_thread")]
async fn verification_trailers() {
    // The first request of each context states the context (and the header signing offer).
    assert_eq!(
        verified_calls(AuthLevel::PKT_PRIVACY, true).await,
        [true, false, true, false]
    );
    // Without header signing, every request states its header.
    assert_eq!(
        verified_calls(AuthLevel::PKT_INTEGRITY, false).await,
        [true, true, true, true]
    );
    // Nothing without packet protection.
    assert_eq!(
        verified_calls(AuthLevel::CONNECT, true).await,
        [false, false, false, false]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn verification_trailer_mismatches() {
    let server = start(ConnectionConfig::new(Vec::new()).with_authenticator(authenticator()));
    // A client that does not add trailers of its own: the tests write them into the stub.
    let config = BindConfig {
        verification_trailer: false,
        header_signing: false,
        ..BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY)
    };
    let rpc = connect(&server, authenticated(config, AuthPackage::Ntlm, "Passw0rd!"))
        .await
        .unwrap();
    let with = |trailer: VerificationTrailer| {
        let mut stub = b"abcd".to_vec();
        trailer.append_to(&mut stub);
        stub
    };
    let denied = |result: Result<Vec<u8>, Error>| {
        matches!(
            result,
            Err(Error::Fault {
                status: status::ERROR_ACCESS_DENIED,
                ..
            })
        )
    };

    // The right context: accepted, and removed from the stub.
    let right = with(VerificationTrailer {
        pcontext: Some((ECHO, NDR64)),
        ..VerificationTrailer::default()
    });
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &right).await.unwrap(), b"abcd");
    assert_eq!(rpc.call(&ECHO, OP_VERIFIED, None, &right).await.unwrap(), [1]);

    // Another interface or transfer syntax than the bind negotiated (an altered bind).
    let other = with(VerificationTrailer {
        pcontext: Some((OTHER, NDR64)),
        ..VerificationTrailer::default()
    });
    assert!(denied(rpc.call(&ECHO, OP_ECHO, None, &other).await));
    let ndr20 = with(VerificationTrailer {
        pcontext: Some((ECHO, ironmsrpc_pdu::NDR20)),
        ..VerificationTrailer::default()
    });
    assert!(denied(rpc.call(&ECHO, OP_ECHO, None, &ndr20).await));

    // The client offered header signing, and the bind arrived without the offer (stripped on the way).
    let stripped = with(VerificationTrailer {
        bitmask: Some(CLIENT_SUPPORT_HEADER_SIGNING),
        ..VerificationTrailer::default()
    });
    assert!(denied(rpc.call(&ECHO, OP_ECHO, None, &stripped).await));

    // A request header that is not the one the client sent (another operation).
    let header = |opnum| {
        with(VerificationTrailer {
            header2: Some(Header2 {
                packet_type: 0,
                data_representation: [0x10, 0, 0, 0],
                // The client's calls so far: 2 to 6.
                call_id: 7,
                context_id: 1,
                opnum,
            }),
            ..VerificationTrailer::default()
        })
    };
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &header(OP_ECHO)).await.unwrap(), b"abcd");
    assert!(denied(rpc.call(&ECHO, OP_ECHO, None, &header(OP_FAIL)).await));

    // An unknown command the server must process.
    let mut mandatory = b"abcd".to_vec();
    mandatory.extend_from_slice(&ironmsrpc_pdu::verification::SIGNATURE);
    mandatory.extend_from_slice(&0xC0FFu16.to_le_bytes());
    mandatory.extend_from_slice(&0u16.to_le_bytes());
    assert!(denied(rpc.call(&ECHO, OP_ECHO, None, &mandatory).await));
    // The association still works.
    assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"after").await.unwrap(), b"after");
}

/// A call given up on (a timeout) is abandoned: the connection stays in step, its late answer is discarded, and the
/// next calls get their own answers. Sealed, so that a lost or extra PDU would break the sequence numbers.
#[tokio::test(flavor = "multi_thread")]
async fn abandoned_calls() {
    let server = start(ConnectionConfig::new(Vec::new()).with_authenticator(authenticator()));
    let config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let rpc = connect(&server, authenticated(config, AuthPackage::Ntlm, "Passw0rd!"))
        .await
        .unwrap();
    let big: Vec<u8> = (0..50_000u32).map(|i| (i % 241) as u8).collect();
    for _ in 0..3 {
        let (number, stub) = gated(&big);
        let slow = tokio::time::timeout(Duration::from_millis(50), rpc.call(&ECHO, OP_GATED, None, &stub)).await;
        assert!(slow.is_err(), "answered before it was let go: {slow:?}");
        open_gate(number);
        assert_eq!(rpc.association().outstanding_calls(), 0);
        // Dropped before its first poll ended: written whole all the same.
        let (number, stub) = gated(&big);
        assert!(poll_once(rpc.call(&ECHO, OP_GATED, None, &stub)).await.is_none());
        open_gate(number);
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"next").await.unwrap(), b"next");
    }
    rpc.close().await.unwrap();
}

/// A service that blocks holds up its own connection only, even on a runtime of one thread: it used to run on it.
#[tokio::test]
async fn a_blocking_service_holds_its_connection_only() {
    let server = start(ConnectionConfig::new(Vec::new()));
    let bind = || async {
        connect(&server, Binder::new(BindConfig::new(vec![ECHO])).unwrap())
            .await
            .unwrap()
    };
    let (blocked, other) = (bind().await, bind().await);
    let (number, stub) = gated(b"blocked");
    let others = async {
        // Let the first call reach its service.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let echoed = other.call(&ECHO, OP_ECHO, None, b"meanwhile").await;
        open_gate(number);
        echoed
    };
    let (gated, echoed) = tokio::join!(blocked.call(&ECHO, OP_GATED, None, &stub), others);
    assert_eq!(echoed.unwrap(), b"meanwhile");
    assert_eq!(gated.unwrap(), stub);
}

/// An alter_context given up on before its answer: the next one waits for that answer, on a connection that works.
/// It used to fail at once.
#[tokio::test(flavor = "multi_thread")]
async fn abandoned_alter_context() {
    let server = start(ConnectionConfig::new(Vec::new()));
    let rpc = connect(&server, Binder::new(BindConfig::new(vec![ECHO])).unwrap())
        .await
        .unwrap();
    // The server answers nothing else on this connection until this call returns.
    let (number, stub) = gated(b"busy");
    let others = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let given_up = tokio::time::timeout(Duration::from_millis(100), rpc.alter_context(OTHER, false)).await;
        assert!(given_up.is_err());
        let open = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            open_gate(number);
        };
        tokio::join!(rpc.alter_context(OTHER, false), open).0
    };
    let (busy, altered) = tokio::join!(rpc.call(&ECHO, OP_GATED, None, &stub), others);
    assert_eq!(busy.unwrap(), stub);
    altered.unwrap();
    assert_eq!(rpc.call(&OTHER, OP_ECHO, None, b"other").await.unwrap(), b"other");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password() {
    let server = start(ConnectionConfig::new(Vec::new()).with_authenticator(authenticator()));
    // NTLM: the auth3 is not answered, so the bind succeeds and the calls are denied.
    let config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let rpc = connect(&server, authenticated(config.clone(), AuthPackage::Ntlm, "wrong"))
        .await
        .unwrap();
    let denied = rpc.call(&ECHO, OP_ECHO, None, b"x").await;
    assert!(
        matches!(
            denied,
            Err(Error::Fault {
                status: status::ERROR_ACCESS_DENIED,
                ..
            })
        ),
        "{denied:?}"
    );
    // SPNEGO: the alter_context that carries the last leg fails.
    let bound = connect(&server, authenticated(config, AuthPackage::Negotiate, "wrong")).await;
    assert!(bound.is_err(), "SPNEGO bind with a wrong password");
}

#[tokio::test(flavor = "multi_thread")]
async fn minimum_authentication_level() {
    let config = ConnectionConfig::new(Vec::new())
        .with_authenticator(authenticator())
        .with_min_auth_level(AuthLevel::PKT_PRIVACY);
    let server = start(config);
    // Unauthenticated calls are denied.
    let rpc = connect(&server, Binder::new(BindConfig::new(vec![ECHO])).unwrap())
        .await
        .unwrap();
    assert!(matches!(
        rpc.call(&ECHO, OP_ECHO, None, b"x").await,
        Err(Error::Fault {
            status: status::ERROR_ACCESS_DENIED,
            ..
        })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http() {
    let services = Services::new(vec![Arc::new(Echo(ECHO)), Arc::new(Echo(OTHER))]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
    let server = Server::new(services, config);
    for level in [AuthLevel::NONE, AuthLevel::PKT_PRIVACY] {
        let channels = HttpChannels::new();
        let connect = || server.connect_http_in_memory(&channels);
        let transport = HttpTransport::direct_on(connect(), connect()).await.unwrap();
        let mut config = BindConfig::new(vec![ECHO, OTHER]).with_auth_level(level);
        config.max_xmit_frag = MIN_MAX_FRAG;
        config.max_recv_frag = MIN_MAX_FRAG;
        let binder = if level == AuthLevel::NONE {
            Binder::new(config).unwrap()
        } else {
            authenticated(config, AuthPackage::Ntlm, "Passw0rd!")
        };
        let rpc = RpcClient::bind(transport, binder).await.unwrap();
        // Enough for the client to acknowledge the OUT channel several times.
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big, "{level:?}");
        // A first request on the context: its verification trailer, when protected, is removed, but not the
        // padding that aligned it.
        let other = rpc.call(&OTHER, OP_ECHO, None, b"other").await.unwrap();
        if level >= AuthLevel::PKT_INTEGRITY {
            assert_eq!(other, b"other\0\0\0");
        } else {
            assert_eq!(other, b"other");
        }
        rpc.close().await.unwrap();
    }
}

/// The three listeners, on TCP as what they do is to accept connections.
#[tokio::test(flavor = "multi_thread")]
async fn the_listeners() {
    async fn call<T: ironmsrpc_tokio::Transport>(transport: T) -> Result<(), Error> {
        let rpc = RpcClient::bind(transport, Binder::new(BindConfig::new(vec![ECHO])).unwrap()).await?;
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"hello").await?, b"hello");
        rpc.close().await
    }

    let server = Server::new(
        Services::new(vec![Arc::new(Echo(ECHO))]),
        ConnectionConfig::new(Vec::new()),
    );
    let (tcp, _task) = server.clone().spawn_local().await.unwrap();
    retry_dropped(async || call(ironmsrpc_tokio::TcpTransport::connect("127.0.0.1", tcp.port()).await?).await)
        .await
        .unwrap();
    let (http, _task) = server.clone().spawn_local_http().await.unwrap();
    retry_dropped(async || call(HttpTransport::direct("127.0.0.1", http.port()).await?).await)
        .await
        .unwrap();
    let (proxy, _task) = server.spawn_local_rpc_proxy(RpcProxyChannels::new()).await.unwrap();
    let connector = Arc::new(ironmsrpc_tokio::http::TcpProxyConnector::new("127.0.0.1", proxy.port()));
    let options = ironmsrpc_tokio::http::ProxyOptions::new("127.0.0.1", "server.example.com", 593);
    let through = async || {
        let connector = Arc::clone(&connector) as Arc<dyn ironmsrpc_tokio::http::ProxyConnector>;
        call(HttpTransport::connect_proxy(connector, &options).await?).await
    };
    retry_dropped(through).await.unwrap();
}

/// Two connections to the RPC proxy of `server`, then the virtual connection through it.
async fn through_proxy(
    server: &Server,
    channels: &RpcProxyChannels,
    auth: Option<ironmsrpc_tokio::http::ProxyAuth>,
) -> Result<HttpTransport, Error> {
    let in_channel = server.connect_rpc_proxy_in_memory(channels);
    let out_channel = server.connect_rpc_proxy_in_memory(channels);
    let mut options = ironmsrpc_tokio::http::ProxyOptions::new("proxy.example.com", "server.example.com", 593);
    options.auth = auth;
    HttpTransport::through_proxy(in_channel, out_channel, &options).await
}

/// Connects in memory to the RPC proxy of a server.
struct InMemory(Server, RpcProxyChannels);

impl ironmsrpc_tokio::http::ProxyConnector for InMemory {
    fn connect(&self) -> ironmsrpc_tokio::http::ProxyConnecting<'_> {
        let stream = self.0.connect_rpc_proxy_in_memory(&self.1);
        Box::pin(async move { Ok(ironmsrpc_tokio::http::ProxyConnection::new(stream)) })
    }
}

fn proxy_auth(package: AuthPackage, password: &str) -> ironmsrpc_tokio::http::ProxyAuth {
    ironmsrpc_tokio::http::ProxyAuth::with_credentials(
        credentials(package, password),
        "HTTP/proxy.example.com",
        ironmsrpc_tokio::default_network_client(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_http_through_a_proxy() {
    use ironmsrpc_tokio::http::{ChannelRecycling, ProxyOptions};

    let services = Services::new(vec![Arc::new(Echo(ECHO))]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
    let server = Server::new(services, config);
    let open = RpcProxyChannels::new();
    let guarded = RpcProxyChannels::with_authenticator(authenticator());
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let cases = [
        (&open, None, AuthLevel::NONE),
        (
            &guarded,
            Some(proxy_auth(AuthPackage::Ntlm, "Passw0rd!")),
            AuthLevel::PKT_PRIVACY,
        ),
        (
            &guarded,
            Some(proxy_auth(AuthPackage::Negotiate, "Passw0rd!")),
            AuthLevel::NONE,
        ),
    ];
    for (channels, auth, level) in cases {
        let transport = through_proxy(&server, channels, auth).await.unwrap();
        let config = BindConfig::new(vec![ECHO]).with_auth_level(level);
        let binder = if level == AuthLevel::NONE {
            Binder::new(config).unwrap()
        } else {
            authenticated(config, AuthPackage::Ntlm, "Passw0rd!")
        };
        let rpc = RpcClient::bind(transport, binder).await.unwrap();
        // Enough for the client to acknowledge the OUT channel through the proxy several times.
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &big).await.unwrap(), big, "{level:?}");
        rpc.close().await.unwrap();
    }

    // Channel recycling, in both forms: IN channels of 128 KiB, OUT channels recycled after 100 KB.
    for recycling in [ChannelRecycling::SameProxy, ChannelRecycling::OtherProxy] {
        let channels = RpcProxyChannels::with_authenticator(authenticator())
            .with_out_channel_lifetime(100_000)
            .with_recycling(recycling);
        let services = Services::new(vec![Arc::new(Echo(ECHO))]);
        let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
        let server = Server::new(services, config);
        let mut options = ProxyOptions::new("proxy.example.com", "server.example.com", 593);
        options.auth = Some(proxy_auth(AuthPackage::Ntlm, "Passw0rd!"));
        options.channel_lifetime = 128 * 1024;
        let connector = Arc::new(InMemory(server, channels.clone()));
        let transport = HttpTransport::connect_proxy(connector, &options).await.unwrap();
        let config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
        let rpc = RpcClient::bind(transport, authenticated(config, AuthPackage::Ntlm, "Passw0rd!"))
            .await
            .unwrap();
        // About 1.2 MB each way: nine IN channels and a dozen OUT channels, within the receive windows of both.
        // A sender left waiting for an acknowledgment would take 30 s on one call; each call has 20 s, room
        // enough for a loaded machine.
        for round in 0..4 {
            let echoed = tokio::time::timeout(Duration::from_secs(20), rpc.call(&ECHO, OP_ECHO, None, &big))
                .await
                .unwrap_or_else(|_| panic!("flow control stalled: {recycling:?} {round}"));
            assert_eq!(echoed.unwrap(), big, "{recycling:?} {round}");
        }
        // Concurrent calls across recycling.
        let calls = (0..8).map(|i| {
            let rpc = &rpc;
            let stub = vec![i; 50_000];
            async move { assert_eq!(rpc.call(&ECHO, OP_ECHO, None, &stub).await.unwrap(), stub) }
        });
        futures_join_all(calls).await;
        rpc.close().await.unwrap();
        let (in_channels, out_channels) = channels.recycled_channels();
        assert!(
            in_channels >= 8 && out_channels >= 10,
            "{recycling:?}: {in_channels} {out_channels}"
        );
    }

    // Without authentication, or with a wrong password, the proxy refuses the channels.
    for auth in [None, Some(proxy_auth(AuthPackage::Ntlm, "wrong"))] {
        let error = through_proxy(&server, &guarded, auth).await.unwrap_err();
        assert!(error.to_string().contains("RPC proxy"), "{error}");
    }
}

/// Large responses to small requests: the acknowledgments alone use the IN channel up, which then recycles. The
/// connection used to fail when one response took more of them than the channel had left.
#[tokio::test(flavor = "multi_thread")]
async fn downloads_recycle_the_in_channel() {
    use ironmsrpc_tokio::http::ProxyOptions;

    let channels = RpcProxyChannels::new();
    let server = Server::new(
        Services::new(vec![Arc::new(Echo(ECHO))]),
        ConnectionConfig::new(Vec::new()),
    );
    let mut options = ProxyOptions::new("proxy.example.com", "server.example.com", 593);
    options.channel_lifetime = 128 * 1024;
    let connector = Arc::new(InMemory(server, channels.clone()));
    let transport = HttpTransport::connect_proxy(connector, &options).await.unwrap();
    let rpc = RpcClient::bind(transport, Binder::new(BindConfig::new(vec![ECHO])).unwrap())
        .await
        .unwrap();
    // Leaves the IN channel some 7 KB: room for the request, not for the 256 acknowledgments of 8 MiB.
    rpc.call(&ECHO, OP_ECHO, None, &vec![1; 120_000]).await.unwrap();
    assert_eq!(channels.recycled_channels().0, 0);
    let size = 8 * 1024 * 1024_u32;
    for _ in 0..2 {
        let downloaded = tokio::time::timeout(
            Duration::from_secs(60),
            rpc.call(&ECHO, OP_DOWNLOAD, None, &size.to_le_bytes()),
        )
        .await
        .expect("the download stalled")
        .unwrap();
        assert_eq!(downloaded.len(), size as usize);
    }
    assert_eq!(channels.recycled_channels().0, 1);
    rpc.close().await.unwrap();
}

/// As above, but the proxy takes no third connection: the call that is receiving fails with the reason. It used to go
/// on one window at a time, each after a wait of 30 seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_whose_in_channel_cannot_be_recycled() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use ironmsrpc_tokio::http::{ProxyConnecting, ProxyConnector, ProxyOptions};

    struct TwoOnly(InMemory, AtomicUsize);

    impl ProxyConnector for TwoOnly {
        fn connect(&self) -> ProxyConnecting<'_> {
            if self.1.fetch_add(1, Ordering::Relaxed) < 2 {
                return self.0.connect();
            }
            Box::pin(async { Err(std::io::Error::other("no more connections")) })
        }
    }

    let server = Server::new(
        Services::new(vec![Arc::new(Echo(ECHO))]),
        ConnectionConfig::new(Vec::new()),
    );
    let mut options = ProxyOptions::new("proxy.example.com", "server.example.com", 593);
    options.channel_lifetime = 128 * 1024;
    let connector = Arc::new(TwoOnly(InMemory(server, RpcProxyChannels::new()), AtomicUsize::new(0)));
    let transport = HttpTransport::connect_proxy(connector, &options).await.unwrap();
    let rpc = RpcClient::bind(transport, Binder::new(BindConfig::new(vec![ECHO])).unwrap())
        .await
        .unwrap();
    rpc.call(&ECHO, OP_ECHO, None, &vec![1; 120_000]).await.unwrap();
    let size = 8 * 1024 * 1024_u32;
    let error = tokio::time::timeout(
        Duration::from_secs(20),
        rpc.call(&ECHO, OP_DOWNLOAD, None, &size.to_le_bytes()),
    )
    .await
    .expect("the download stalled")
    .unwrap_err();
    assert!(error.to_string().contains("no more connections"), "{error}");
}

/// Polls `future` once and drops it: `None` if it was not done (the call was sent and then abandoned).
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

/// `[in]` and `[out]` pipes streamed across fragments, sealed: the request goes out as it is marshaled, other calls
/// wait for its end, and the response is decoded chunk by chunk as its fragments come.
#[tokio::test(flavor = "multi_thread")]
async fn streaming_pipes() {
    use ironmsrpc_ndr::{NdrEncoder, PipeRead, StreamDecoder};

    let config = ConnectionConfig::new(Vec::new()).with_authenticator(authenticator());
    let server = start(config);
    for ndr64 in [false, true] {
        let config = BindConfig::new(vec![ECHO])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let rpc = Arc::new(
            connect(&server, authenticated(config, AuthPackage::Ntlm, "Passw0rd!"))
                .await
                .unwrap(),
        );
        let syntax = rpc.context(&ECHO).unwrap().syntax;

        let mut call = rpc.start_call(&ECHO, OP_PIPE, None).await.unwrap();
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&3_u32).unwrap();
        // Another call meanwhile: it goes out after this request.
        let other = tokio::spawn({
            let rpc = Arc::clone(&rpc);
            async move { rpc.call(&ECHO, OP_ECHO, None, b"between").await.unwrap() }
        });
        for chunk in 0..50_u32 {
            let values: Vec<u32> = (0..1000).map(|i| chunk * 1000 + i).collect();
            e.write_pipe_chunk(&values).unwrap();
            call.send(&e.take_written()).await.unwrap();
            tokio::task::yield_now().await;
        }
        e.write_pipe_end::<u32>().unwrap();
        let mut response = call.finish(&e.into_inner()).unwrap();

        let mut d = StreamDecoder::new(syntax);
        let mut scaled = Vec::new();
        let mut parts = 0;
        loop {
            match d.read_pipe_chunk::<u32>().unwrap() {
                PipeRead::NeedMore => {
                    d.feed(&response.next().await.unwrap().expect("more response")).unwrap();
                    parts += 1;
                }
                PipeRead::Chunk(chunk) => scaled.extend(chunk),
                PipeRead::End => break,
            }
        }
        while let Some(part) = response.next().await.unwrap() {
            d.feed(&part).unwrap();
        }
        assert_eq!(d.read_value::<u32>().unwrap(), Some(50_000));
        assert!(parts > 10, "{parts} response fragments");
        assert_eq!(scaled, (0..50_000_u32).map(|v| v * 3).collect::<Vec<_>>());
        assert_eq!(other.await.unwrap(), b"between");
        assert!(RESPONDED_EARLY.load(Ordering::Relaxed));

        // A whole response, and a request abandoned halfway: the connection goes on.
        let mut call = rpc.start_call(&ECHO, OP_ECHO, None).await.unwrap();
        call.send(&[7; 10_000]).await.unwrap();
        let echoed = call.finish(&[8; 10_000]).unwrap().collect().await.unwrap();
        assert_eq!(echoed.len(), 20_000);
        let mut call = rpc.start_call(&ECHO, OP_PIPE, None).await.unwrap();
        call.send(&[0; 20_000]).await.unwrap();
        drop(call);
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"after").await.unwrap(), b"after");
        // A response of many fragments left unread fills its buffer and holds the reader up; dropping it lets the
        // connection go on.
        let call = rpc.start_call(&ECHO, OP_ECHO, None).await.unwrap();
        let unread = call.finish(&vec![1; 200_000]).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let held = tokio::time::timeout(Duration::from_millis(300), rpc.call(&ECHO, OP_ECHO, None, b"held")).await;
        assert!(held.is_err(), "the reader waits for the unread response");
        drop(unread);
        assert_eq!(rpc.call(&ECHO, OP_ECHO, None, b"freed").await.unwrap(), b"freed");
        let fault = rpc.start_call(&ECHO, OP_FAIL, None).await.unwrap().finish(b"").unwrap();
        assert!(matches!(
            fault.collect().await,
            Err(Error::Fault { status: FAILURE, .. })
        ));
    }
}

/// A proxy connection that cannot be made, at any point of a virtual connection that recycles its channels (as a
/// machine that drops connections for a while does): the calls fail or succeed, and none waits forever. Everything is
/// in memory: the time is paused, and only goes on when nothing else does.
#[tokio::test(start_paused = true)]
async fn rpc_over_http_recycling_with_a_failed_connection() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ironmsrpc_tokio::http::{ChannelRecycling, ProxyConnecting, ProxyConnector, ProxyOptions};

    #[derive(Debug, Clone, Copy)]
    enum Failure {
        /// The connection times out, a while later.
        Late,
        /// The connection is made, then closed by the other end at once.
        Closed,
        /// The proxy gets the connection; the client gives up on it.
        Abandoned,
        /// The connection is made, and nothing gets through it, either way.
        Stalled,
        /// The connection is never made, nor fails (a SYN dropped on its way).
        Hanging,
    }

    /// Fails its `fail`-th connection (counted from 1).
    struct Failing {
        inner: InMemory,
        made: AtomicUsize,
        fail: usize,
        how: Failure,
        /// The other ends of stalled connections, kept open.
        stalled: Mutex<Vec<DuplexStream>>,
    }

    impl ProxyConnector for Failing {
        fn connect(&self) -> ProxyConnecting<'_> {
            let n = self.made.fetch_add(1, Ordering::SeqCst) + 1;
            if n != self.fail {
                return self.inner.connect();
            }
            let how = self.how;
            if let Failure::Stalled = how {
                let (stream, other) = tokio::io::duplex(1 << 20);
                self.stalled.lock().unwrap().push(other);
                return Box::pin(async move { Ok(ironmsrpc_tokio::http::ProxyConnection::new(stream)) });
            }
            let real = self.inner.connect();
            Box::pin(async move {
                let error = |kind| std::io::Error::new(kind, "the connection failed");
                match how {
                    Failure::Late => {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        Err(error(std::io::ErrorKind::TimedOut))
                    }
                    Failure::Closed => {
                        let (stream, other) = tokio::io::duplex(1024);
                        drop(other);
                        Ok(ironmsrpc_tokio::http::ProxyConnection::new(stream))
                    }
                    Failure::Abandoned => {
                        drop(real.await?);
                        Err(error(std::io::ErrorKind::TimedOut))
                    }
                    Failure::Hanging => core::future::pending().await,
                    Failure::Stalled => unreachable!("answered above"),
                }
            })
        }
    }

    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    for recycling in [ChannelRecycling::SameProxy, ChannelRecycling::OtherProxy] {
        // Short recycling time-outs, so that a stalled step fails soon.
        let channels = RpcProxyChannels::new()
            .with_out_channel_lifetime(100_000)
            .with_recycling(recycling)
            .with_recycle_timeout(Duration::from_secs(1));
        let services = Services::new(vec![Arc::new(Echo(ECHO))]);
        let server = Server::new(services, ConnectionConfig::new(Vec::new()));
        // The first two connections open the virtual connection; the later ones recycle its channels.
        for (fail, how) in (3..9).flat_map(|n| {
            [
                (n, Failure::Late),
                (n, Failure::Closed),
                (n, Failure::Abandoned),
                (n, Failure::Stalled),
                (n, Failure::Hanging),
            ]
        }) {
            let mut options = ProxyOptions::new("proxy.example.com", "server.example.com", 593);
            options.channel_lifetime = 128 * 1024;
            options.recycle_timeout = Duration::from_secs(1);
            let failing = {
                Arc::new(Failing {
                    inner: InMemory(server.clone(), channels.clone()),
                    made: AtomicUsize::new(0),
                    fail,
                    how,
                    stalled: Mutex::default(),
                })
            };
            tokio::time::timeout(Duration::from_secs(30), async {
                let transport = HttpTransport::connect_proxy(failing, &options).await.unwrap();
                let rpc = RpcClient::bind(transport, Binder::new(BindConfig::new(vec![ECHO])).unwrap())
                    .await
                    .unwrap();
                for _ in 0..3 {
                    let _ = rpc.call(&ECHO, OP_ECHO, None, &big).await;
                }
                let calls = (0..8).map(|i| {
                    let rpc = &rpc;
                    let stub = vec![i; 50_000];
                    async move { rpc.call(&ECHO, OP_ECHO, None, &stub).await }
                });
                futures_join_all(calls).await;
                let _ = rpc.close().await;
            })
            .await
            .unwrap_or_else(|_| panic!("{recycling:?}: hung with connection {fail} failed ({how:?})"));
        }
    }
}

/// An echo request whose body never comes is dropped after the proxy's request time-out, not held forever (with
/// its task and socket).
#[tokio::test(flavor = "multi_thread")]
async fn rpc_proxy_drops_a_request_without_its_body() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let channels = RpcProxyChannels::new().with_request_timeout(Duration::from_millis(500));
    let server = Server::new(
        Services::new(vec![Arc::new(Echo(ECHO))]),
        ConnectionConfig::new(Vec::new()),
    );
    let mut stream = server.connect_rpc_proxy_in_memory(&channels);
    stream
        .write_all(b"RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 16\r\n\r\n")
        .await
        .unwrap();
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the proxy still waits for the body");
}

/// NTLM in SPNEGO, whose last token leaves out the `mechListMIC` and says that all is done.
#[derive(Debug)]
struct WithoutMic(SspiProvider);

fn der(tag: u8, content: &[&[u8]]) -> Vec<u8> {
    let content = content.concat();
    let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
    let header = match (high, low) {
        (0, 0..=0x7F) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [header, content].concat()
}

impl SecurityProvider for WithoutMic {
    fn auth_type(&self) -> AuthType {
        AuthType::GSS_NEGOTIATE
    }

    fn step(&mut self, server_token: Option<&[u8]>) -> ConnectorResult<SecurityToken> {
        const SPNEGO: &[u8] = &[0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
        const NTLM: &[u8] = &[0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
        const ACCEPT_COMPLETED: &[u8] = &[0x0A, 0x01, 0x00];
        let start = |token: &[u8]| token.windows(8).position(|w| w == b"NTLMSSP\0");
        let challenge = server_token.map(|token| start(token).map(|start| &token[start..]));
        if challenge == Some(None) {
            // The server's last token: it accepted.
            return Ok(SecurityToken {
                token: Vec::new(),
                complete: true,
            });
        }
        let mut step = self.0.step(challenge.flatten())?;
        let token = der(0xA2, &[&der(0x04, &[&step.token])]);
        step.token = if server_token.is_none() {
            let init = der(0x30, &[&der(0xA0, &[&der(0x30, &[NTLM])]), &token]);
            der(0x60, &[SPNEGO, &der(0xA0, &[&init])])
        } else {
            step.complete = false;
            der(0xA1, &[&der(0x30, &[&der(0xA0, &[ACCEPT_COMPLETED]), &token])])
        };
        Ok(step)
    }

    fn token_size(&mut self, level: AuthLevel) -> ConnectorResult<usize> {
        self.0.token_size(level)
    }

    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        self.0.protect(pdu)
    }

    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ConnectorResult<()> {
        self.0.unprotect(pdu)
    }
}

/// Passes PDUs on, with another authentication level in their `sec_trailer`.
async fn rewrite_level(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    level: AuthLevel,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    loop {
        let mut pdu = vec![0; 16];
        from.read_exact(&mut pdu).await?;
        let length = |at: usize| usize::from(u16::from_le_bytes([pdu[at], pdu[at + 1]]));
        let (frag_length, auth_length) = (length(8), length(10));
        pdu.resize(frag_length, 0);
        from.read_exact(&mut pdu[16..]).await?;
        if auth_length != 0 {
            pdu[frag_length - auth_length - 8 + 1] = level.0;
        }
        to.write_all(&pdu).await?;
        to.flush().await?;
    }
}

/// A login in SPNEGO needs the password of a listed user at every level, whatever name the client gives, and also when it
/// leaves out what SPNEGO adds.
#[tokio::test]
async fn every_spnego_login_proves_the_password() {
    let mut accepted = Vec::new();
    let clients = libraries().into_iter().map(Some).chain([None]);
    for library in clients {
        for level in [
            AuthLevel::CONNECT,
            AuthLevel::CALL,
            AuthLevel::PKT,
            AuthLevel::PKT_INTEGRITY,
            AuthLevel::PKT_PRIVACY,
        ] {
            for user in ["/GUEST", "/guest", "EXAMPLE\\/GUEST", "GUEST", "alice", "nobody"] {
                // The last one is that of the first user.
                for password in ["wrong", "", "Passw0rd!"] {
                    if user == "alice" && password == "Passw0rd!" {
                        continue;
                    }
                    let server = start(ConnectionConfig::new(Vec::new()).with_authenticator(authenticator()));
                    let mut credentials = Credentials::new(user, password);
                    // The client would raise these two: they are written on the way.
                    let is_rewritten = matches!(level, AuthLevel::CALL | AuthLevel::PKT);
                    let used = if is_rewritten { AuthLevel::CONNECT } else { level };
                    let config = BindConfig::new(vec![ECHO]).with_auth_level(used);
                    let binder = if let Some(library) = library {
                        credentials.package = AuthPackage::Negotiate;
                        sspi_binder(config, &credentials.with_backend(library), "host/testserver")
                    } else {
                        credentials.package = AuthPackage::Ntlm;
                        let network = ironmsrpc_tokio::default_network_client();
                        SspiProvider::new(&credentials, "host/testserver", network)
                            .and_then(|ntlm| Binder::with_security(config, Box::new(WithoutMic(ntlm))))
                            .map_err(Error::from)
                    };
                    let Ok(binder) = binder else {
                        continue;
                    };
                    let mut stream = server.connect_in_memory().into_inner();
                    if is_rewritten {
                        let (near, far) = tokio::io::duplex(65_536);
                        let ((client_read, client_write), (server_read, server_write)) =
                            (tokio::io::split(far), tokio::io::split(stream));
                        tokio::spawn(rewrite_level(client_read, server_write, level));
                        tokio::spawn(rewrite_level(server_read, client_write, used));
                        stream = near;
                    }
                    let Ok(rpc) = RpcClient::bind(StreamTransport::new(stream), binder).await else {
                        continue;
                    };
                    if let Ok(name) = rpc.call(&ECHO, OP_WHOAMI, None, b"").await {
                        let name = String::from_utf8(name).unwrap();
                        accepted.push(format!("{library:?} {level:?} {user} {password:?}: {name}"));
                    }
                }
            }
        }
    }
    assert!(accepted.is_empty(), "{accepted:#?}");
}

/// So does one to the RPC proxy.
#[tokio::test]
async fn every_spnego_login_to_the_proxy_proves_the_password() {
    let server = start(ConnectionConfig::new(Vec::new()));
    let mut accepted = Vec::new();
    for library in libraries() {
        for user in ["/GUEST", "GUEST", "alice"] {
            for password in ["wrong", ""] {
                let mut credentials = Credentials::new(user, password).with_backend(library);
                credentials.package = AuthPackage::Negotiate;
                let auth = ironmsrpc_tokio::http::ProxyAuth::with_credentials(
                    credentials,
                    "HTTP/proxy.example.com",
                    ironmsrpc_tokio::default_network_client(),
                );
                let channels = RpcProxyChannels::with_authenticator(authenticator());
                if through_proxy(&server, &channels, Some(auth)).await.is_ok() {
                    accepted.push(format!("{library:?} {user} {password:?}"));
                }
            }
        }
    }
    assert!(accepted.is_empty(), "{accepted:#?}");
}
