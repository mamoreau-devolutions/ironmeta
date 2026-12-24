//! A side that accepts the connection and then does nothing does not hold the proxy for ever.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{BindConfig, Binder, Credentials};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_pdu::{AuthLevel, AuthType, BindAck, ContextResult, NDR20, Pdu, PduBody, SyntaxId};
use ironmsrpc_proxy::{AllowAll, ProxyError, Relay, relay, reoriginate, reoriginate_streams, reoriginate_to};
use ironmsrpc_server::{ConnectionConfig, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, sspi_binder};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
const OTHER: SyntaxId = SyntaxId::new(Uuid::new(0x8765_4321, 0x0FED, 0xCBA9, [8, 7, 6, 5, 4, 3, 2, 1]), 2, 0);
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
/// More than any default limit. The clock is paused: this takes no time.
const HOUR: Duration = Duration::from_secs(3600);

type Proxy = JoinHandle<Result<(), ProxyError>>;

fn duplex() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(64 * 1024)
}

fn binder(interfaces: Vec<SyntaxId>) -> ironmsrpc_tokio::Result<Binder> {
    Ok(Binder::new(BindConfig::new(interfaces).with_ndr64(false))?)
}

async fn receive(stream: &mut DuplexStream) -> Pdu {
    let mut pdu = vec![0; 16];
    stream.read_exact(&mut pdu).await.unwrap();
    pdu.resize(usize::from(u16::from_le_bytes([pdu[8], pdu[9]])), 0);
    stream.read_exact(&mut pdu[16..]).await.unwrap();
    Pdu::decode(&mut ReadCursor::new(&pdu)).unwrap()
}

/// Answers a bind, accepting all it offers.
async fn accept(stream: &mut DuplexStream) {
    let pdu = receive(stream).await;
    let PduBody::Bind(bind) = pdu.body else {
        panic!("not a bind")
    };
    let results = bind.contexts.iter().map(|_| ContextResult::accepted(NDR20)).collect();
    let ack = BindAck {
        results,
        ..BindAck::default()
    };
    let ack = encode_vec(&Pdu::new(pdu.call_id, PduBody::BindAck(ack))).unwrap();
    stream.write_all(&ack).await.unwrap();
}

/// Makes calls through a proxy whose server does not answer: they fail, and only the first one waits.
async fn calls_fail(client: DuplexStream) {
    let start = Instant::now();
    let rpc = RpcClient::bind(StreamTransport::new(client), binder(vec![ECHO]).unwrap())
        .await
        .unwrap();
    for _ in 0..2 {
        let call = tokio::time::timeout(HOUR, rpc.call(&ECHO, 0, None, b"x"));
        match call.await.expect("the call ends") {
            Err(Error::Fault { status, .. }) => assert_eq!(status, RPC_S_SERVER_UNAVAILABLE),
            other => panic!("{other:?}"),
        }
    }
    assert!(start.elapsed() < Duration::from_secs(120), "{:?}", start.elapsed());
}

#[tokio::test(start_paused = true)]
async fn a_server_that_does_not_answer_the_bind() {
    let (client, near) = duplex();
    let (far, _server) = duplex();
    let _proxy: Proxy = tokio::spawn(async move {
        let inbound = ConnectionConfig::new(Vec::new());
        reoriginate_streams(
            near,
            far,
            |interfaces| binder(interfaces.to_vec()),
            inbound,
            &mut AllowAll,
        )
        .await
    });
    calls_fail(client).await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_to_the_server_that_never_comes() {
    let (client, near) = duplex();
    let _proxy: Proxy = tokio::spawn(async move {
        let connect =
            |_, _| std::future::pending::<ironmsrpc_tokio::Result<RpcClient<StreamTransport<DuplexStream>>>>();
        let inbound = ConnectionConfig::new(Vec::new());
        reoriginate_to(StreamTransport::new(near), connect, inbound, &mut AllowAll).await
    });
    calls_fail(client).await;
}

/// The association is there, but not the interface of the call, which takes an `alter_context`.
#[tokio::test(start_paused = true)]
async fn a_server_that_does_not_answer_an_alter_context() {
    let (client, near) = duplex();
    let (far, mut server) = duplex();
    let outbound = RpcClient::bind(StreamTransport::new(far), binder(vec![OTHER]).unwrap());
    let (outbound, ()) = tokio::join!(outbound, accept(&mut server));
    let outbound = outbound.unwrap();
    let _proxy: Proxy = tokio::spawn(async move {
        let inbound = ConnectionConfig::new(vec![ECHO]);
        reoriginate(StreamTransport::new(near), &outbound, inbound, &mut AllowAll).await
    });
    calls_fail(client).await;
}

/// A proxy that terminates the association, whose clients make no call.
fn terminate(near: DuplexStream, inbound: ConnectionConfig) -> Proxy {
    tokio::spawn(async move {
        let connect = |_, _| async { Err::<RpcClient<StreamTransport<DuplexStream>>, _>(Error::Closed) };
        reoriginate_to(StreamTransport::new(near), connect, inbound, &mut AllowAll).await
    })
}

async fn is_given_up(proxy: Proxy) {
    let ended = tokio::time::timeout(HOUR, proxy)
        .await
        .expect("the proxy ends")
        .unwrap();
    assert!(matches!(ended, Err(ProxyError::Protocol(_))), "{ended:?}");
}

fn with_users() -> ConnectionConfig {
    let users = SspiAuthenticator::new("PROXY", vec![User::new("bob", "GATEWAY", "pr0xy!")]);
    ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(users))
}

/// The bind of a client that authenticates: the first of its legs.
fn authenticated_bind() -> Vec<u8> {
    let config = BindConfig::new(vec![ECHO]).with_auth_level(AuthLevel::PKT_PRIVACY);
    let mut binder = sspi_binder(config, &Credentials::new("GATEWAY\\bob", "pr0xy!"), "host/proxy").unwrap();
    binder.start().unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_log_in() {
    // Nothing at all.
    let (_client, near) = duplex();
    is_given_up(terminate(near, ConnectionConfig::new(Vec::new()))).await;

    // Half of a login.
    let (mut client, near) = duplex();
    let proxy = terminate(near, with_users());
    client.write_all(&authenticated_bind()).await.unwrap();
    assert!(matches!(receive(&mut client).await.body, PduBody::BindAck(_)));
    is_given_up(proxy).await;

    // None, where one is needed.
    let (mut client, near) = duplex();
    let proxy = terminate(near, with_users().with_min_auth_level(AuthLevel::PKT_PRIVACY));
    let bind = binder(vec![ECHO]).unwrap().start().unwrap();
    client.write_all(&bind).await.unwrap();
    assert!(matches!(receive(&mut client).await.body, PduBody::BindAck(_)));
    is_given_up(proxy).await;
}

/// A client may keep an association that it does not use.
#[tokio::test(start_paused = true)]
async fn an_idle_client_stays() {
    for inbound in [
        ConnectionConfig::new(Vec::new()),
        with_users().with_min_auth_level(AuthLevel::PKT_PRIVACY),
    ] {
        let config = BindConfig::new(vec![ECHO]);
        let binder = if inbound.authenticator.is_none() {
            Binder::new(config).unwrap()
        } else {
            let config = config.with_auth_level(AuthLevel::PKT_PRIVACY);
            sspi_binder(config, &Credentials::new("GATEWAY\\bob", "pr0xy!"), "host/proxy").unwrap()
        };
        let (client, near) = duplex();
        let proxy = terminate(near, inbound);
        let rpc = RpcClient::bind(StreamTransport::new(client), binder).await.unwrap();
        tokio::time::sleep(HOUR).await;
        assert!(!proxy.is_finished());
        // The answer of a server that cannot be reached.
        let result = rpc.call(&ECHO, 0, None, b"x").await;
        assert!(
            matches!(result, Err(Error::Fault { status, .. }) if status == RPC_S_SERVER_UNAVAILABLE),
            "{result:?}"
        );
    }
}

fn relaying(near: DuplexStream, far: DuplexStream) -> Proxy {
    tokio::spawn(async move {
        relay(
            StreamTransport::new(near),
            StreamTransport::new(far),
            Relay::new(AllowAll),
        )
        .await
        .map(|_| ())
    })
}

#[tokio::test(start_paused = true)]
async fn a_relayed_login_that_never_comes() {
    // The client sends nothing.
    let ((_client, near), (far, _server)) = (duplex(), duplex());
    is_given_up(relaying(near, far)).await;

    // The server does not answer.
    let ((mut client, near), (far, _server)) = (duplex(), duplex());
    let proxy = relaying(near, far);
    client.write_all(&authenticated_bind()).await.unwrap();
    is_given_up(proxy).await;

    // The client does not go on with its login.
    let ((mut client, near), (far, mut server)) = (duplex(), duplex());
    let proxy = relaying(near, far);
    client.write_all(&authenticated_bind()).await.unwrap();
    accept(&mut server).await;
    is_given_up(proxy).await;
}

#[tokio::test(start_paused = true)]
async fn an_idle_relayed_client_stays() {
    // Without a login, with one whose last leg is the client's, and with one that ends with the server's answer.
    for auth_type in [None, Some(AuthType::WINNT), Some(AuthType::NETLOGON)] {
        let ((mut client, near), (far, mut server)) = (duplex(), duplex());
        let proxy = relaying(near, far);
        let mut bind = binder(vec![ECHO]).unwrap().start().unwrap();
        if let Some(auth_type) = auth_type {
            let mut pdu = Pdu::decode(&mut ReadCursor::new(&authenticated_bind())).unwrap();
            pdu.auth.as_mut().unwrap().auth_type = auth_type;
            bind = encode_vec(&pdu).unwrap();
        }
        client.write_all(&bind).await.unwrap();
        accept(&mut server).await;
        receive(&mut client).await;
        if auth_type == Some(AuthType::WINNT) {
            let mut leg = Pdu::new(1, PduBody::Auth3);
            leg.auth = Pdu::decode(&mut ReadCursor::new(&bind)).unwrap().auth;
            client.write_all(&encode_vec(&leg).unwrap()).await.unwrap();
        }
        tokio::time::sleep(HOUR).await;
        assert!(!proxy.is_finished(), "{auth_type:?}");
        // Still relayed.
        client
            .write_all(&encode_vec(&Pdu::new(7, PduBody::Orphaned)).unwrap())
            .await
            .unwrap();
        if auth_type == Some(AuthType::WINNT) {
            assert!(matches!(receive(&mut server).await.body, PduBody::Auth3));
        }
        assert!(matches!(receive(&mut server).await.body, PduBody::Orphaned));
    }
}
