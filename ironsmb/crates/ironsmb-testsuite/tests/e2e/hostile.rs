//! Clients that break the rules on purpose, against the test server.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ironsmb_tokio::connector::{KdcClient, SessionSetup};
use ironsmb_tokio::pdu::{
    Capabilities, CloseFlags, CloseRequest, Command, CreateRequest, Dialect, FLAGS_OFFSET, FileId, Header, Message,
    NegotiateRequest, NtStatus, QueryDirectoryRequest, ReadRequest, RequestBody, SecurityMode, TreeConnectRequest,
    chain_compound, transport_frame, transport_frame_len,
};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, Error, OpenOptions};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::common::{Fixture, PATIENCE, SHARE, credentials, patient};
use crate::forger::{altering_relay, forging_relay, one_byte_more};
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

fn negotiate() -> RequestBody {
    RequestBody::Negotiate(NegotiateRequest {
        security_mode: SecurityMode::SIGNING_ENABLED,
        capabilities: Capabilities::LARGE_MTU,
        client_guid: [7; 16],
        dialects: vec![Dialect::SMB_3_0_2],
        contexts: Vec::new(),
    })
}

/// A connection that negotiated SMB 3.0.2 (one credit granted).
async fn negotiated(fixture: &Fixture) -> TcpStream {
    let mut stream = TcpStream::connect(fixture.addr()).await.expect("connect");
    send(&mut stream, &request(0, 1, negotiate())).await;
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

async fn raw_session(fixture: &Fixture) -> RawClient {
    let mut client = RawClient::connect(fixture.addr(), ClientConfig::default()).await;
    client.authenticate(&credentials()).await;
    client
}

/// Sends one encrypted request and returns the status of its response.
async fn status(client: &mut RawClient, header: Header, body: RequestBody) -> NtStatus {
    client.send_encrypted(vec![(header, body)]).await;
    client.receive().await.expect("a response")[0].header.status
}

/// [MS-SMB2] 3.3.5.2.3: a message id is good for one request; a replayed one ends the connection.
#[tokio::test]
async fn a_replayed_message_id_ends_the_connection() {
    let fixture = Fixture::start().await;
    let mut client = raw_session(&fixture).await;
    let header = client.header(Command::Echo);
    let first = status(&mut client, header.clone(), RequestBody::Echo).await;
    assert_eq!(first, NtStatus::SUCCESS);
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_none(), "the same message again");
}

/// [MS-SMB2] 3.3.5.2.5: a request pays for the payload it moves.
#[tokio::test]
async fn undercharged_requests_are_refused() {
    let fixture = Fixture::start().await;
    let mut client = raw_session(&fixture).await;
    for (charge, expected) in [(1, NtStatus::INVALID_PARAMETER), (2, NtStatus::NETWORK_NAME_DELETED)] {
        // It has no tree: that is what the server says once the charge is right.
        let mut header = client.header(Command::Read);
        header.credit_charge = charge;
        let body = RequestBody::Read(ReadRequest {
            length: 65537,
            ..ReadRequest::default()
        });
        assert_eq!(status(&mut client, header, body).await, expected, "{charge} credits");
    }
}

/// [MS-SMB2] 3.3.5.18: no directory listing larger than `MaxTransactSize`.
#[tokio::test]
async fn responses_are_not_larger_than_negotiated() {
    let fixture = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        max_io_size: 65536,
        ..config
    })
    .await;
    let mut client = raw_session(&fixture).await;
    let mut header = client.header(Command::QueryDirectory);
    header.credit_charge = 2;
    let body = RequestBody::QueryDirectory(QueryDirectoryRequest {
        output_buffer_length: 65537,
        ..QueryDirectoryRequest::default()
    });
    assert_eq!(status(&mut client, header, body).await, NtStatus::INVALID_PARAMETER);
}

/// [MS-SMB2] 3.3.5.2.9: CLOSE, LOCK and LOGOFF go on while the session reauthenticates.
#[tokio::test]
async fn closes_go_on_during_a_reauthentication() {
    let fixture = Fixture::start().await;
    let mut client = raw_session(&fixture).await;
    let mut setup = SessionSetup::new(&client.info, &credentials(), Arc::new(KdcClient)).expect("setup");
    let request = setup.start().expect("first token");
    let header = client.header(Command::SessionSetup);
    let started = status(&mut client, header, RequestBody::SessionSetup(request)).await;
    assert_eq!(started, NtStatus::MORE_PROCESSING_REQUIRED);
    // It has no tree: the CLOSE gets past the session, a CREATE does not.
    let header = client.header(Command::Close);
    let close = RequestBody::Close(CloseRequest {
        flags: CloseFlags::empty(),
        file_id: FileId::default(),
    });
    assert_eq!(status(&mut client, header, close).await, NtStatus::NETWORK_NAME_DELETED);
    let header = client.header(Command::Create);
    let create = RequestBody::Create(CreateRequest::default());
    assert_eq!(
        status(&mut client, header, create).await,
        NtStatus::USER_SESSION_DELETED
    );
}

/// Sessions nobody authenticated do not pile up on a connection.
#[tokio::test]
async fn sessions_being_set_up_are_limited() {
    let fixture = Fixture::start().await;
    let mut client = RawClient::connect(fixture.addr(), ClientConfig::default()).await;
    let started = client.start_sessions(&credentials(), 200).await;
    assert!((1..200).contains(&started), "{started}");
}

/// [MS-SMB2] 3.3.5.2.6: a command that does not exist ends the connection.
#[tokio::test]
async fn an_unknown_command_ends_the_connection() {
    let fixture = Fixture::start().await;
    let mut stream = negotiated(&fixture).await;
    let mut message = request(1, 1, RequestBody::Echo);
    message[12] = 0x50;
    send(&mut stream, &message).await;
    assert!(receive(&mut stream).await.is_none());
}

/// [MS-SMB2] 3.3.5.2.4: a NEGOTIATE that claims to be signed is refused.
#[tokio::test]
async fn a_signed_negotiate_is_refused() {
    let fixture = Fixture::start().await;
    let mut stream = TcpStream::connect(fixture.addr()).await.expect("connect");
    let mut message = request(0, 1, negotiate());
    message[FLAGS_OFFSET] |= 0x08;
    send(&mut stream, &message).await;
    let response = receive(&mut stream).await.expect("a response");
    let response = Message::decode_response(&response).expect("decode");
    assert_eq!(response.header.status, NtStatus::INVALID_PARAMETER);
}

/// A server cannot have written or read more than it was asked to: the counts would send the caller past its data.
#[tokio::test]
async fn counts_beyond_the_request_are_refused() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let (relay, altering) = altering_relay(fixture.addr(), one_byte_more).await;
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect(relay, "localhost", config).await.expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("count.txt", &options).await.expect("open");
    assert_eq!(file.write_at(0, b"data").await.expect("write"), 4);
    altering.store(true, Ordering::SeqCst);
    let written = file.write_at(0, b"data").await;
    assert!(matches!(written, Err(Error::Protocol(_))), "{written:?}");
    let read = file.read_at(0, 4).await;
    assert!(matches!(read, Err(Error::Protocol(_))), "{read:?}");
}

/// Nothing signs the guest flag of a SESSION_SETUP response: a client that requires encryption must not take it as
/// a reason to go on in clear.
#[tokio::test]
async fn a_forged_guest_session_does_not_turn_encryption_off() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let (relay, altering) = altering_relay(fixture.addr(), |frame| {
        let status = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
        // SESSION_SETUP with STATUS_SUCCESS: SMB2_SESSION_FLAG_IS_GUEST, without SMB2_FLAGS_SIGNED.
        if frame.starts_with(b"\xFESMB") && frame[12] == 1 && status == 0 {
            frame[16] &= !0x08;
            frame[66] |= 1;
        }
    })
    .await;
    altering.store(true, Ordering::SeqCst);
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect(relay, "localhost", config).await.expect("connect");
    let result = client.authenticate(&credentials()).await;
    assert!(result.is_err(), "encrypted: {}", result.is_ok_and(|s| s.is_encrypted()));
}

/// [MS-SMB2] 3.2.4.2.4, 3.3.5.7: the TREE_CONNECT of SMB 3.1.1 is signed even when nobody requires signing, and
/// FSCTL_VALIDATE_NEGOTIATE_INFO always is.
#[tokio::test]
async fn tree_connects_are_signed_whatever_the_configuration() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    for dialect in [Dialect::SMB_3_0_2, Dialect::SMB_3_1_1] {
        let config = ClientConfig {
            require_signing: false,
            always_sign: false,
            ..ClientConfig::default().with_dialect_range(dialect, dialect)
        };
        let tree = fixture.tree(config).await;
        tree.write_file("unsigned.txt", b"data").await.expect("write");
    }
    let mut client = raw_session(&fixture).await;
    let header = client.header(Command::TreeConnect);
    let connect = RequestBody::TreeConnect(TreeConnectRequest {
        flags: 0,
        path: format!("\\\\localhost\\{SHARE}"),
    });
    client.send_clear(header, connect).await;
    assert!(client.receive().await.is_none(), "the server ends the connection");
}
