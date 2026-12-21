//! Clients that break the rules on purpose, against the test server.

use std::sync::atomic::Ordering;
use std::time::Duration;

use ironsmb_tokio::pdu::{
    Capabilities, Command, Dialect, Header, Message, NegotiateRequest, RequestBody, SecurityMode, chain_compound,
    transport_frame, transport_frame_len,
};
use ironsmb_tokio::{Client, ClientConfig, Error, OpenOptions};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::common::{Fixture, PATIENCE, SHARE, credentials, patient};
use crate::forger::forging_relay;
use crate::raw::RawClient;

fn request(message_id: u64, credit_charge: u16, body: RequestBody) -> Vec<u8> {
    let header = Header {
        message_id,
        credit_charge,
        credits: 1,
        ..Header::default()
    };
    Message::request(header, body).encode().expect("encode")
}

async fn send(stream: &mut TcpStream, message: &[u8]) {
    stream
        .write_all(&transport_frame(message).expect("frame"))
        .await
        .expect("write");
}

/// The next frame, or `None` once the server closed the connection.
async fn receive(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 4];
    let read = tokio::time::timeout(PATIENCE, stream.read_exact(&mut prefix))
        .await
        .expect("the server answers or closes");
    read.ok()?;
    let mut frame = vec![0u8; transport_frame_len(prefix).expect("length")];
    stream.read_exact(&mut frame).await.ok()?;
    Some(frame)
}

/// A connection that negotiated SMB 3.0.2 (one credit granted).
async fn negotiated(fixture: &Fixture) -> TcpStream {
    let mut stream = TcpStream::connect(fixture.addr()).await.expect("connect");
    let negotiate = RequestBody::Negotiate(NegotiateRequest {
        security_mode: SecurityMode::SIGNING_ENABLED,
        capabilities: Capabilities::LARGE_MTU,
        client_guid: [7; 16],
        dialects: vec![Dialect::SMB_3_0_2],
        contexts: Vec::new(),
    });
    send(&mut stream, &request(0, 1, negotiate)).await;
    receive(&mut stream).await.expect("NEGOTIATE response");
    stream
}

/// [MS-SMB2] 3.3.5.2.3: a request charged more credits than the client holds ends the connection, whether it is
/// one multi-credit request or the second message of a compound chain sent with one credit.
#[tokio::test]
async fn requests_beyond_the_credits_granted_end_the_connection() {
    let fixture = Fixture::start().await;

    let mut stream = negotiated(&fixture).await;
    send(&mut stream, &request(1, 1, RequestBody::Echo)).await;
    assert!(
        receive(&mut stream).await.is_some(),
        "a request within its credits is answered"
    );
    send(&mut stream, &request(2, 64, RequestBody::Echo)).await;
    assert!(receive(&mut stream).await.is_none(), "64 credits spent, 1 granted");

    let mut stream = negotiated(&fixture).await;
    let mut chain = vec![request(1, 1, RequestBody::Echo), request(2, 1, RequestBody::Echo)];
    chain_compound(&mut chain);
    send(&mut stream, &chain.concat()).await;
    assert!(receive(&mut stream).await.is_none(), "two requests on one credit");
}

/// A transport header announcing 16 MiB, then nothing: the server neither waits forever for the rest nor holds
/// the memory up front; it serves other clients meanwhile.
#[tokio::test]
async fn an_announced_frame_that_never_comes() {
    let fixture = Fixture::start().await;
    let mut idle = Vec::new();
    for _ in 0..32 {
        let mut stream = TcpStream::connect(fixture.addr()).await.expect("connect");
        stream.write_all(&[0, 0xFF, 0xFF, 0xFF]).await.expect("write");
        idle.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut stream = negotiated(&fixture).await;
    send(&mut stream, &request(1, 1, RequestBody::Echo)).await;
    assert!(receive(&mut stream).await.is_some());
    drop(idle);
}

/// [MS-SMB2] 3.3.5.2.1.1: an encrypted request whose header names another session than the one whose key decrypted
/// it, or that starts with a related operation, ends the connection.
#[tokio::test]
async fn encrypted_requests_name_their_own_session() {
    let fixture = Fixture::start().await;
    let mut client = RawClient::connect(fixture.addr(), ClientConfig::default()).await;
    client.authenticate(&credentials()).await;
    let header = client.header(Command::Echo);
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_some(), "its own session");
    let mut header = client.header(Command::Echo);
    header.session_id += 1;
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_none(), "another session");
}

/// [MS-SMB2] 3.2.5.1.3: the client checks a response with the keys of the session of its request. A response naming
/// a session the client does not know used to go through unchecked.
#[tokio::test]
async fn forged_responses_are_refused() {
    let fixture = Fixture::start().await;
    std::fs::write(fixture.path("true.txt"), b"true").expect("write");
    let (relay, forging) = forging_relay(fixture.addr()).await;
    let config = ClientConfig {
        require_signing: true,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect(relay, "localhost", config).await.expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let file = tree
        .open("true.txt", &OpenOptions::new().read(true))
        .await
        .expect("open");
    assert_eq!(file.read_at(0, 4).await.expect("read"), b"true"[..]);
    forging.store(true, Ordering::SeqCst);
    let result = file.read_at(0, 4).await;
    assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
}
