//! Named pipes end to end: the async client over SMB to ironsmb-server, whose pipe `echorpc` is served by
//! ironmsrpc-server's `PipeServer`. Binds without security (the SMB session authenticates) and with NTLM at
//! packet privacy, calls with stubs larger than a fragment and than the SMB transact size.

#![cfg(feature = "smb")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::Compat;
use ironmsrpc_async::connector::{
    AuthPackage, BindConfig, Binder, Credentials, KdcClient, SecurityUse, SspiBackend, security_provider,
};
use ironmsrpc_async::np::{self, smb};
use ironmsrpc_async::{AsyncRpcClient, Error};
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, PipeEndpoint, PipeServer, Service, Services, SspiAuthenticator, StubInput, StubOutput,
    User as RpcUser,
};
use ironsmb_server::{PipeFactory, PipeHandler, Server, ServerConfig, User as SmbUser};

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const SMB_PASSWORD: &str = "Wonderland-2026";

struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            0 => Ok(stub.to_vec()),
            1 => Ok(call.client.unwrap_or_default().as_bytes().to_vec()),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }

    fn streams(&self, opnum: u16) -> bool {
        opnum == OP_STREAM
    }

    /// Echoes each part of the request as it comes.
    fn call_streaming(
        &self,
        _call: &CallInfo<'_>,
        _opnum: u16,
        input: &mut StubInput,
        output: &mut StubOutput,
    ) -> Result<(), u32> {
        for part in input.by_ref() {
            STREAMED_PARTS.fetch_add(1, Ordering::Relaxed);
            if !output.send(part) {
                break;
            }
        }
        Ok(())
    }
}

/// Streams: the request is echoed part by part.
const OP_STREAM: u16 = 2;

/// The parts of requests the streaming echo got.
static STREAMED_PARTS: AtomicUsize = AtomicUsize::new(0);

/// ironmsrpc-server's pipe endpoint as ironsmb-server's pipe handler.
struct RpcPipe(PipeServer);

impl PipeHandler for RpcPipe {
    fn write(&mut self, data: &[u8]) {
        self.0.write(data);
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.0.next_message()
    }
}

async fn start_server() -> ironsmb_server::ServerHandle {
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![RpcUser::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let endpoint = PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), config);
    let factory: PipeFactory = Arc::new(move || Box::new(RpcPipe(endpoint.open())));
    let smb = ServerConfig::default()
        .with_user(SmbUser::new("alice", SMB_PASSWORD))
        .with_pipe("echorpc", factory);
    let server = Server::bind("127.0.0.1:0", smb).await.unwrap();
    server.spawn()
}

/// An SMB session in memory with `server`, whose own listener nobody connects to.
async fn ipc(server: &ironsmb_server::ServerHandle, library: SspiBackend) -> smb::Tree {
    let (stream, served) = tokio::io::duplex(64 * 1024);
    server.serve_stream(served, None);
    let (client, driver) = smb::Client::connect(Compat(stream), "localhost", smb::ClientConfig::default())
        .await
        .unwrap();
    tokio::spawn(driver);
    let mut credentials = Credentials::new("alice", SMB_PASSWORD);
    credentials.package = AuthPackage::Ntlm;
    credentials.backend = library;
    np::connect_ipc(&client, &credentials, None)
        .await
        .expect("SMB session and IPC$")
}

async fn check<S>(rpc: &mut AsyncRpcClient<S>)
where
    S: futures_util::io::AsyncRead + futures_util::io::AsyncWrite + Unpin,
{
    for len in [0, 100, 20_000, 200_000] {
        let stub: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        assert_eq!(rpc.call(&ECHO, 0, None, &stub).await.unwrap(), stub, "{len} bytes");
    }
    match rpc.call(&ECHO, 7, None, &[]).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, status::NCA_S_OP_RNG_ERROR),
        other => panic!("an unknown opnum: {other:?}"),
    }

    // A streaming call: the pipe server hands the service the request as it is written.
    let big: Vec<u8> = (0..100_000u32).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let before = STREAMED_PARTS.load(Ordering::Relaxed);
    let mut call = rpc.start_call(&ECHO, OP_STREAM, None).await.unwrap();
    for piece in big.chunks(9000) {
        call.send(piece).await.unwrap();
    }
    let echoed = call.finish(b"end").await.unwrap().collect().await.unwrap();
    assert_eq!(echoed.len(), big.len() + 3);
    assert_eq!(&echoed[..big.len()], &big[..]);
    // Fragment by fragment, not whole.
    assert!(STREAMED_PARTS.load(Ordering::Relaxed) - before > 10);
    // Dropped halfway: the next call goes on.
    {
        let mut call = rpc.start_call(&ECHO, OP_STREAM, None).await.unwrap();
        call.send(&big).await.unwrap();
    }
    assert_eq!(rpc.call(&ECHO, 0, None, b"next").await.unwrap(), b"next");
}

#[tokio::test(flavor = "multi_thread")]
async fn rpc_over_a_named_pipe() {
    rpc_over_a_named_pipe_with(SspiBackend::Portable).await;
}

/// Windows' own SSPI, for the SMB session and inside the pipe.
#[cfg(windows)]
#[tokio::test]
async fn rpc_over_a_named_pipe_with_the_system_library() {
    rpc_over_a_named_pipe_with(SspiBackend::System).await;
}

async fn rpc_over_a_named_pipe_with(library: SspiBackend) {
    let server = start_server().await;
    let ipc = ipc(&server, library).await;

    // No RPC security: the SMB session authenticated the client.
    let binder = Binder::new(BindConfig::new(vec![ECHO]).with_ndr64(false)).unwrap();
    let mut rpc = np::bind_pipe(&ipc, "echorpc", binder, None)
        .await
        .expect("bind over the pipe");
    check(&mut rpc).await;
    rpc.close().await.unwrap();

    // NTLM at packet privacy over the same IPC$ tree, on a second open of the pipe.
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    credentials.backend = library;
    let provider = security_provider(&credentials, "host/testserver", Arc::new(KdcClient), SecurityUse::Rpc).unwrap();
    let config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let binder = Binder::with_security(config, provider).unwrap();
    let mut rpc = np::bind_pipe(&ipc, "echorpc", binder, None)
        .await
        .expect("authenticated bind");
    assert_eq!(rpc.association().auth_level(), AuthLevel::PKT_PRIVACY);
    check(&mut rpc).await;
    let whoami = rpc.call(&ECHO, 1, None, &[]).await.unwrap();
    assert_eq!(String::from_utf8(whoami).unwrap(), "EXAMPLE\\alice");

    // A pipe the server does not have.
    let binder = Binder::new(BindConfig::new(vec![ECHO])).unwrap();
    match np::bind_pipe(&ipc, "missing", binder, None).await {
        Err(Error::Smb(e)) => assert!(e.is_not_found(), "{e}"),
        other => panic!("a missing pipe: {other:?}"),
    }
}
