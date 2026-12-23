//! Clients that break the rules on purpose, against the test server.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ironsmb_tokio::connector::{KdcClient, SessionSetup};
use ironsmb_tokio::pdu::CompletionFilter;
use ironsmb_tokio::pdu::fscc::fsctl;
use ironsmb_tokio::pdu::{
    Capabilities, CloseFlags, CloseRequest, Command, CreateRequest, Dialect, FLAGS_OFFSET, FileId, HEADER_SIZE, Header,
    HeaderFlags, IoctlFlags, IoctlRequest, LockElement, LockFlags, LockRequest, Message, NegotiateRequest, NtStatus,
    QueryDirectoryRequest, ReadRequest, RequestBody, ResponseBody, SecurityMode, SessionSetupRequest,
    TreeConnectRequest, ValidateNegotiateInfoRequest, chain_compound, transport_frame, transport_frame_len,
};
use ironsmb_tokio::{Client, ClientConfig, EncryptionMode, Error, OpenOptions};
use tokio::io::DuplexStream;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::common::{Fixture, PATIENCE, SHARE, credentials, patient};
use crate::forger::{
    altering_relay, create_options_relay, forging_relay, half_the_data, longer_outputs, one_byte_more,
    separators_in_names, unsigned_ioctls, without_last_token,
};
use crate::raw::{RawClient, smb1_negotiate};

fn request(message_id: u64, credit_charge: u16, body: RequestBody) -> Vec<u8> {
    let header = Header {
        message_id,
        credit_charge,
        credits: 1,
        ..Header::default()
    };
    Message::request(header, body).encode().expect("encode")
}

async fn send(stream: &mut DuplexStream, message: &[u8]) {
    stream
        .write_all(&transport_frame(message).expect("frame"))
        .await
        .expect("write");
}

/// The next frame, or `None` once the server closed the connection.
async fn receive(stream: &mut DuplexStream) -> Option<Vec<u8>> {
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
async fn negotiated(fixture: &Fixture) -> DuplexStream {
    let mut stream = fixture.connect();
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

/// A connection whose client reads nothing: the server is held up writing the NEGOTIATE response.
async fn held_up(fixture: &Fixture) -> DuplexStream {
    let (mut client, server) = tokio::io::duplex(16);
    fixture.serve(server);
    send(&mut client, &request(0, 1, negotiate())).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    client
}

/// Checks that the server closed the connection, without reading what it had to say.
async fn closed(stream: &mut DuplexStream) {
    tokio::time::timeout(PATIENCE, async {
        while stream.write_all(&[0; 4]).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the server closes the connection");
}

/// A client that does not read its answers does not keep its connection when the server closes it.
#[tokio::test]
async fn connections_close_while_the_client_does_not_read() {
    let fixture = Fixture::start().await;
    let mut client = held_up(&fixture).await;
    fixture.close_connections();
    closed(&mut client).await;
}

/// [MS-SMB2] 3.3.6.3: connections on which nobody logs in end at the limit, wherever they stopped; the others stay.
/// The limit is far longer than any login takes, and its time passes only once these are done.
#[tokio::test]
async fn connections_without_a_login_end() {
    const LIMIT: Duration = Duration::from_secs(3600);
    let fixture = Fixture::with_config(|mut config| {
        config.login_timeout = LIMIT;
        config
    })
    .await;
    let config = || patient(ClientConfig::default());
    let mut logged_in = RawClient::connect(fixture.connect(), config()).await;
    logged_in.authenticate(&credentials()).await;

    let mut silent = fixture.connect();
    let mut half_way = RawClient::connect(fixture.connect(), config()).await;
    assert_eq!(half_way.start_sessions(&credentials(), 1).await, 1);
    let mut held_up = held_up(&fixture).await;

    // The clock jumps to the next timer whenever there is nothing else to do.
    tokio::time::pause();
    tokio::time::sleep(LIMIT / 2).await;
    assert_eq!(half_way.start_sessions(&credentials(), 1).await, 1);
    tokio::time::sleep(LIMIT / 2).await;
    assert!(receive(&mut silent).await.is_none());
    assert!(half_way.receive().await.is_none());
    closed(&mut held_up).await;
    tokio::time::resume();

    let header = logged_in.header(Command::Echo);
    logged_in.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(logged_in.receive().await.is_some());
}

/// A transport header announcing 16 MiB, then nothing: the server neither waits forever for the rest nor holds
/// the memory up front; it serves other clients meanwhile.
#[tokio::test]
async fn an_announced_frame_that_never_comes() {
    let fixture = Fixture::start().await;
    let mut idle = Vec::new();
    for _ in 0..32 {
        let mut stream = fixture.connect();
        stream.write_all(&[0, 0xFF, 0xFF, 0xFF]).await.expect("write");
        idle.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut stream = negotiated(&fixture).await;
    send(&mut stream, &request(1, 1, RequestBody::Echo)).await;
    assert!(receive(&mut stream).await.is_some());
    drop(idle);
}

/// [MS-SMB2] 3.3.5.3: Windows clients begin in SMB1. They do so once, and get SMB 2.0.2 when there is nothing newer.
#[tokio::test]
async fn smb1_negotiates_smb2() {
    let fixture = Fixture::start().await;
    let mut client = RawClient::connect_from_smb1(fixture.connect(), ClientConfig::default()).await;
    client.authenticate(&credentials()).await;
    let header = client.header(Command::Echo);
    client.send_encrypted(vec![(header, RequestBody::Echo)]).await;
    assert!(client.receive().await.is_some());

    let mut twice = fixture.connect();
    assert!(smb1_negotiate(&mut twice).await.is_some());
    assert!(smb1_negotiate(&mut twice).await.is_none());

    let old = Fixture::with_config(|config| ironsmb_server::ServerConfig {
        dialects: vec![Dialect::SMB_2_0_2],
        ..config
    })
    .await;
    let response = smb1_negotiate(&mut old.connect()).await.expect("a response");
    assert!(
        matches!(&response.body, ResponseBody::Negotiate(body) if body.dialect == Dialect::SMB_2_0_2),
        "{response:?}"
    );
}

/// [MS-SMB2] 3.3.5.2.1.1: an encrypted request whose header names another session than the one whose key decrypted
/// it, or that starts with a related operation, ends the connection.
#[tokio::test]
async fn encrypted_requests_name_their_own_session() {
    let fixture = Fixture::start().await;
    let mut client = RawClient::connect(fixture.connect(), ClientConfig::default()).await;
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
    let (relay, forging) = forging_relay(fixture.connect());
    let config = ClientConfig {
        require_signing: true,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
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

/// Takes the signature off the final SESSION_SETUP response.
#[expect(clippy::ptr_arg, reason = "what `altering_relay` takes")]
fn unsigned_session_setup(frame: &mut Vec<u8>) {
    // Command, and Status: success.
    if frame[12] == 1 && frame[8..12] == [0; 4] {
        frame[16] &= !0x08;
        frame[48..64].fill(0);
    }
}

/// [MS-SMB2] 3.2.5.1.3, 3.2.5.3.1: the final SESSION_SETUP response is signed on every dialect, and a client that
/// requires signing (or whose server does) wants to see it. SMB 3.0.2 and earlier used to take an unsigned one.
#[tokio::test]
async fn the_final_session_setup_response_must_be_signed() {
    for server_requires in [false, true] {
        let fixture = Fixture::with_config(|mut config| {
            config.require_signing = server_requires;
            config
        })
        .await;
        for dialect in Dialect::ALL {
            let (relay, altering) = altering_relay(fixture.connect(), unsigned_session_setup);
            altering.store(true, Ordering::SeqCst);
            let config = ClientConfig {
                require_signing: !server_requires,
                ..patient(ClientConfig::default().with_dialect_range(dialect, dialect))
            };
            let client = Client::connect_stream(relay, "localhost", config)
                .await
                .expect("connect");
            let result = client.authenticate(&credentials()).await;
            assert!(
                matches!(&result, Err(Error::Connector(e)) if e.to_string().contains("not signed")),
                "{dialect:?}, required by the server: {server_requires}: {result:?}"
            );
        }
    }
}

async fn raw_session(fixture: &Fixture) -> RawClient {
    let mut client = RawClient::connect(fixture.connect(), ClientConfig::default()).await;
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
    let mut client = RawClient::connect(fixture.connect(), ClientConfig::default()).await;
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
    let mut stream = fixture.connect();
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
    let (relay, altering) = altering_relay(fixture.connect(), one_byte_more);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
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

/// Nor can it return more than the client has room for.
#[tokio::test]
async fn outputs_beyond_the_request_are_refused() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let (relay, altering) = altering_relay(fixture.connect(), longer_outputs);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("output.txt", &options).await.expect("open");
    let root = tree
        .open("", &OpenOptions::new().read(true).directory(true))
        .await
        .expect("open the root");
    file.metadata().await.expect("metadata");
    root.list("*").await.expect("a listing");
    altering.store(true, Ordering::SeqCst);
    let metadata = file.metadata().await;
    assert!(matches!(metadata, Err(Error::Protocol(_))), "{metadata:?}");
    let interfaces = session.network_interfaces().await;
    assert!(matches!(interfaces, Err(Error::Protocol(_))), "{interfaces:?}");
    let entries = root.list("*").await;
    assert!(matches!(entries, Err(Error::Protocol(_))), "{entries:?}");
    let (changes, ()) = tokio::join!(root.change_notify(CompletionFilter::FILE_NAME, false), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::fs::write(fixture.path("new.txt"), b"x").expect("write");
        drop(tree.open("another.txt", &options).await);
    });
    assert!(matches!(changes, Err(Error::Protocol(_))), "{changes:?}");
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
    let (relay, altering) = altering_relay(fixture.connect(), |frame| {
        let status = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
        // SESSION_SETUP with STATUS_SUCCESS: SMB2_SESSION_FLAG_IS_GUEST, without SMB2_FLAGS_SIGNED.
        if frame.starts_with(b"\xFESMB") && frame[12] == 1 && status == 0 {
            frame[16] &= !0x08;
            frame[66] |= 1;
        }
    });
    altering.store(true, Ordering::SeqCst);
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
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

/// A READ may return less than it was asked for before the end of the file: the rest is read, not lost.
#[tokio::test]
async fn short_reads_are_continued() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    let data = crate::common::pattern(300_000, 7);
    std::fs::write(fixture.path("short.bin"), &data).expect("write");
    let (relay, altering) = altering_relay(fixture.connect(), half_the_data);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree");
    altering.store(true, Ordering::SeqCst);
    let read = tree.read_file("short.bin").await.expect("read");
    assert_eq!(read.len(), data.len());
    assert!(read == data, "the same bytes");
}

/// A name in a listing is one of a file in the directory: with a separator, a download would leave its folder.
#[tokio::test]
async fn listed_names_have_no_separators() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    std::fs::write(fixture.path("..#up.txt"), [1]).expect("write");
    let (relay, altering) = altering_relay(fixture.connect(), separators_in_names);
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree");
    assert_eq!(tree.list_directory("").await.expect("list")[0].file_name, "..#up.txt");
    altering.store(true, Ordering::SeqCst);
    let error = tree.list_directory("").await.expect_err("a separator");
    assert!(error.to_string().contains("separator"), "{error}");
}

/// What is deleted or renamed is the link itself, as Windows clients do, not what it leads to.
#[tokio::test]
async fn links_are_not_followed_to_delete_them() {
    let fixture = Fixture::start().await;
    let (relay, opens) = create_options_relay(fixture.connect());
    let client = Client::connect_stream(relay, "localhost", patient(ClientConfig::default()))
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree");
    tree.create_directory("dir").await.expect("mkdir");
    tree.write_file("a.txt", b"a").await.expect("write");
    opens.lock().expect("lock").clear();
    tree.rename("a.txt", "b.txt", false).await.expect("rename");
    tree.remove_file("b.txt").await.expect("rm");
    tree.remove_directory("dir").await.expect("rmdir");
    let opens = opens.lock().expect("lock").clone();
    // FILE_OPEN_REPARSE_POINT.
    assert_eq!(opens.iter().filter(|options| *options & 0x0020_0000 != 0).count(), 3);
    assert_eq!(opens.len(), 3);
}

/// The chunks of a file said to end at the largest offset do not go beyond it.
#[tokio::test]
async fn reads_near_the_largest_offset() {
    let fixture = Fixture::with_config(|mut config| {
        config.require_signing = false;
        config
    })
    .await;
    std::fs::write(fixture.path("small.bin"), [1; 10]).expect("write");
    // The EndOfFile of a FileNetworkOpenInformation.
    let (relay, altering) = altering_relay(fixture.connect(), |frame| {
        const END_OF_FILE: usize = HEADER_SIZE + 8 + 40;
        if frame[12] == 16 && frame.len() >= END_OF_FILE + 8 {
            frame[END_OF_FILE..END_OF_FILE + 8].fill(0xFF);
        }
    });
    let config = ClientConfig {
        require_signing: false,
        always_sign: false,
        ..patient(ClientConfig::default())
    };
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree");
    let file = tree
        .open("small.bin", &OpenOptions::new().read(true))
        .await
        .expect("open");
    altering.store(true, Ordering::SeqCst);
    assert_eq!(file.metadata().await.expect("metadata").len(), u64::MAX);
    // The server has nothing there, or refuses the offset.
    if let Ok(read) = file.read_to_end_from(u64::MAX - 100).await {
        assert!(read.is_empty());
    }
    assert_eq!(file.read_at(0, 100).await.expect("read"), [1; 10]);
}

/// Data that would end beyond the largest offset is refused, not wrapped to the start of the file.
#[tokio::test]
async fn writes_do_not_wrap_around() {
    let fixture = Fixture::start().await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let file = tree
        .open("wrap.bin", &OpenOptions::new().write(true).create(true))
        .await
        .expect("open");
    file.write_all_at(0, b"start").await.expect("write");
    let chunk = tree.session().client().connection_info().max_write_size as usize;
    let error = file
        .write_all_at(u64::MAX, &vec![1; chunk + 1])
        .await
        .expect_err("too far");
    assert!(matches!(error, Error::InvalidInput(_)), "{error}");
    assert_eq!(std::fs::read(fixture.path("wrap.bin")).expect("read"), b"start");
    // One request with this offset appends ([MS-SMB2] 2.2.21).
    file.write_all_at(u64::MAX, b" end").await.expect("append");
    assert_eq!(std::fs::read(fixture.path("wrap.bin")).expect("read"), b"start end");
}

/// [MS-SMB2] 3.3.5.14: a LOCK sent again with its LockSequence succeeds without being carried out twice.
#[tokio::test]
async fn a_repeated_lock_is_not_taken_twice() {
    let fixture = Fixture::with_config(|mut config| {
        config.multichannel = true;
        config
    })
    .await;
    let tree = fixture.tree(ClientConfig::default()).await;
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("locked.txt", &options).await.expect("open");
    let lock = async |lock_sequence: u32, flags: LockFlags| {
        let request = RequestBody::Lock(LockRequest {
            lock_sequence,
            file_id: file.file_id(),
            locks: vec![LockElement {
                offset: 0,
                length: 10,
                flags,
            }],
        });
        let response = tree
            .session()
            .request_raw(request, tree.tree_id(), false, HeaderFlags::empty())
            .await;
        response.expect("response").header.status
    };
    let exclusive = LockFlags::EXCLUSIVE_LOCK | LockFlags::FAIL_IMMEDIATELY;
    // Bucket 1, number 1; then the same again.
    assert_eq!(lock(0x11, exclusive).await, NtStatus::SUCCESS);
    assert_eq!(lock(0x11, exclusive).await, NtStatus::SUCCESS);
    // Another number is another request, and bucket 0 keeps none.
    assert_eq!(lock(0x12, exclusive).await, NtStatus::LOCK_NOT_GRANTED);
    assert_eq!(lock(0x01, exclusive).await, NtStatus::LOCK_NOT_GRANTED);
    assert_eq!(lock(0x13, LockFlags::UNLOCK).await, NtStatus::SUCCESS);
    assert_eq!(lock(0x13, LockFlags::UNLOCK).await, NtStatus::SUCCESS);
    assert_eq!(lock(0x14, LockFlags::UNLOCK).await, NtStatus::RANGE_NOT_LOCKED);
}

/// [MS-SMB2] 3.3.5.15: IOCTLs that are not FSCTLs, and FSCTLs about no file that name one.
#[tokio::test]
async fn malformed_ioctls_are_refused() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let ioctl = async |flags: IoctlFlags, file_id: FileId| {
        let request = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::QUERY_NETWORK_INTERFACE_INFO,
            file_id,
            input: Vec::new(),
            max_input_response: 0,
            max_output_response: 65536,
            flags,
        });
        let response = session
            .request_raw(request, ipc.tree_id(), false, HeaderFlags::empty())
            .await;
        response.expect("response").header.status
    };
    let file = FileId {
        persistent: 1,
        volatile: 1,
    };
    assert_eq!(
        ioctl(IoctlFlags::empty(), FileId::RELATED).await,
        NtStatus::NOT_SUPPORTED
    );
    assert_eq!(ioctl(IoctlFlags::IS_FSCTL, file).await, NtStatus::INVALID_PARAMETER);
}

/// [MS-SMB2] 3.2.5.14.12: a negotiation that cannot be validated ends the connection.
#[tokio::test]
async fn a_doubtful_negotiation_ends_the_connection() {
    let fixture = Fixture::start().await;
    let (relay, forging) = altering_relay(fixture.connect(), unsigned_ioctls);
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_0_2);
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    client.echo().await.expect("echo");
    forging.store(true, Ordering::SeqCst);
    session.tree_connect(SHARE).await.expect_err("not validated");
    let error = client.echo().await.expect_err("the connection ended");
    assert!(matches!(error, Error::Closed(_)), "{error}");
}

/// [MS-SMB2] 3.2.5.5: a man in the middle who takes SMB 3.x off the client's offer gets it SMB 2.1, without
/// encryption: the validation finds that out, signed even when the client does not sign its other requests.
#[tokio::test]
async fn a_downgrade_to_smb2_is_noticed() {
    for always_sign in [true, false] {
        let fixture = Fixture::start().await;
        let mut server = fixture.connect();
        let (client_end, mut relay) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            let mut prefix = [0u8; 4];
            relay.read_exact(&mut prefix).await.expect("read");
            let mut frame = vec![0u8; transport_frame_len(prefix).expect("length")];
            relay.read_exact(&mut frame).await.expect("read");
            // DialectCount: SMB 2.1, the first, stays alone.
            frame[HEADER_SIZE + 2] = 1;
            server
                .write_all(&transport_frame(&frame).expect("frame"))
                .await
                .expect("write");
            let _ = tokio::io::copy_bidirectional(&mut relay, &mut server).await;
        });
        let config = ClientConfig {
            always_sign,
            ..ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_3_0_2)
        };
        let client = Client::connect_stream(client_end, "localhost", patient(config))
            .await
            .expect("connect");
        assert_eq!(client.connection_info().dialect, Dialect::SMB_2_1);
        let session = client.authenticate(&credentials()).await.expect("authenticate");
        session.tree_connect(SHARE).await.expect_err("not validated");
        client.echo().await.expect_err("the connection ended");
    }
}

/// A server that does not finish the authentication has not proven who it is.
#[tokio::test]
async fn an_unfinished_authentication_is_refused() {
    let fixture = Fixture::start().await;
    let (relay, forging) = altering_relay(fixture.connect(), without_last_token);
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_0_2);
    let client = Client::connect_stream(relay, "localhost", config)
        .await
        .expect("connect");
    forging.store(true, Ordering::SeqCst);
    let error = client.authenticate(&credentials()).await.expect_err("unfinished");
    assert!(error.to_string().contains("before the authentication"), "{error}");
}

/// [MS-SMB2] 3.3.5.15.12: a client without room for the answer is not one to talk to.
#[tokio::test]
async fn a_validation_without_room_for_its_answer_ends_the_connection() {
    let fixture = Fixture::start().await;
    let config = ClientConfig::default().with_dialect_range(Dialect::SMB_3_0, Dialect::SMB_3_0_2);
    let client = fixture.client(config).await;
    let session = client.authenticate(&credentials()).await.expect("authenticate");
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    let info = client.connection_info();
    let input = ValidateNegotiateInfoRequest {
        capabilities: info.client_capabilities,
        guid: info.client_guid,
        security_mode: info.client_security_mode,
        dialects: info.offered_dialects.clone(),
    }
    .encode()
    .expect("encode");
    let request = RequestBody::Ioctl(IoctlRequest {
        ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
        file_id: FileId::RELATED,
        input,
        max_input_response: 0,
        max_output_response: 23,
        flags: IoctlFlags::IS_FSCTL,
    });
    let result = session
        .request_raw(request, tree.tree_id(), false, HeaderFlags::empty())
        .await;
    assert!(result.is_err(), "{result:?}");
}

/// What a client may make the server keep, and compare for each new lock, is limited.
#[tokio::test]
async fn locks_and_unread_pipes_are_limited() {
    let fixture = Fixture::start().await;
    let session = fixture.session(ClientConfig::default()).await;
    let tree = session.tree_connect(SHARE).await.expect("tree");
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = tree.open("locks.bin", &options).await.expect("open");
    let flags = LockFlags::EXCLUSIVE_LOCK | LockFlags::FAIL_IMMEDIATELY;
    let locks = |range: std::ops::Range<u64>| -> Vec<LockElement> {
        range
            .map(|offset| LockElement {
                offset,
                length: 1,
                flags,
            })
            .collect()
    };
    file.lock_ranges(&locks(0..8192))
        .await
        .expect("as many as there may be");
    let refused = |error: Error| match error {
        Error::Status { status, .. } => assert_eq!(status, NtStatus::INSUFFICIENT_RESOURCES),
        other => panic!("{other}"),
    };
    refused(file.lock_ranges(&locks(9000..9001)).await.expect_err("one more"));

    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let pipe = ipc
        .open("srvsvc", &OpenOptions::new().read(true).write(true))
        .await
        .expect("pipe");
    let mebibyte = vec![0; 1 << 20];
    for _ in 0..16 {
        assert_eq!(pipe.write_at(0, &mebibyte).await.expect("write"), mebibyte.len());
    }
    refused(pipe.write_at(0, &mebibyte).await.expect_err("nothing was read"));
    pipe.read_at(0, 4096).await.expect("a fault");
    pipe.write_at(0, &mebibyte).await.expect("read meanwhile");
}

/// The keys of an encrypted session protect the refusal of its reauthentication; it ends then.
#[tokio::test]
async fn a_failed_reauthentication_is_answered_encrypted() {
    let fixture = Fixture::start().await;
    let mut client = raw_session(&fixture).await;
    let header = client.header(Command::SessionSetup);
    let setup = SessionSetupRequest {
        security_buffer: vec![1, 2, 3],
        ..SessionSetupRequest::default()
    };
    let refused = status(&mut client, header, RequestBody::SessionSetup(setup)).await;
    assert_eq!(refused, NtStatus::LOGON_FAILURE);
    let header = client.header(Command::TreeConnect);
    let connect = TreeConnectRequest {
        flags: 0,
        path: format!(r"\\server\{SHARE}"),
    };
    client
        .send_encrypted(vec![(header, RequestBody::TreeConnect(connect))])
        .await;
    assert!(client.receive().await.is_none(), "the session is gone");
}

/// [MS-SMB2] 3.3.5.2.7.2: a related request uses the handle that the one before it names, not only one it opened, and
/// one without a handle before it fails.
#[tokio::test]
async fn related_requests_take_the_handle_of_the_one_before() {
    let fixture = Fixture::start().await;
    std::fs::write(fixture.path("a.txt"), b"abc").expect("write");
    let mut client = RawClient::connect(fixture.connect(), ClientConfig::default()).await;
    client.authenticate(&credentials()).await;
    let header = client.header(Command::TreeConnect);
    let connect = RequestBody::TreeConnect(TreeConnectRequest {
        path: format!("\\\\localhost\\{SHARE}"),
        ..TreeConnectRequest::default()
    });
    client.send_encrypted(vec![(header, connect)]).await;
    let tree_id = client.receive().await.expect("a response")[0].header.tree_id;
    let mut next = |command, related: bool| {
        let mut header = client.header(command);
        header.tree_id = tree_id;
        if related {
            header.flags |= HeaderFlags::RELATED_OPERATIONS;
        }
        header
    };
    let read = |file_id| {
        RequestBody::Read(ReadRequest {
            length: 3,
            file_id,
            ..ReadRequest::default()
        })
    };
    let close = || {
        RequestBody::Close(CloseRequest {
            flags: CloseFlags::empty(),
            file_id: FileId::RELATED,
        })
    };
    let open = RequestBody::Create(CreateRequest {
        desired_access: OpenOptions::new().read(true).access,
        create_disposition: ironsmb_tokio::pdu::fscc::CreateDisposition::OPEN,
        name: "a.txt".to_owned(),
        ..CreateRequest::default()
    });
    let header = next(Command::Create, false);
    let chains = [
        vec![next(Command::Read, false), next(Command::Close, true)],
        vec![
            next(Command::Echo, false),
            next(Command::Read, true),
            next(Command::Close, true),
        ],
    ];
    client.send_encrypted(vec![(header, open)]).await;
    let Some(ResponseBody::Create(created)) = client.receive().await.map(|mut messages| messages.remove(0).body) else {
        panic!("not opened");
    };
    let [named, without] = chains;
    let mut statuses = Vec::new();
    for (headers, first) in [(named, read(created.file_id)), (without, RequestBody::Echo)] {
        let bodies = match headers.len() {
            3 => vec![first, read(FileId::RELATED), close()],
            _ => vec![first, close()],
        };
        client.send_encrypted(headers.into_iter().zip(bodies).collect()).await;
        let responses = client.receive().await.expect("responses");
        statuses.push(responses.iter().map(|r| r.header.status).collect::<Vec<_>>());
    }
    assert_eq!(
        statuses,
        [
            vec![NtStatus::SUCCESS, NtStatus::SUCCESS],
            vec![NtStatus::SUCCESS, NtStatus::INVALID_HANDLE, NtStatus::INVALID_HANDLE],
        ]
    );

    // Related to nothing.
    let mut stream = negotiated(&fixture).await;
    let mut alone = request(1, 1, RequestBody::Echo);
    alone[FLAGS_OFFSET] |= HeaderFlags::RELATED_OPERATIONS.bits() as u8;
    send(&mut stream, &alone).await;
    let answer = receive(&mut stream).await.expect("a response");
    let answer = Message::decode_response(&answer).expect("decode");
    assert_eq!(answer.header.status, NtStatus::INVALID_PARAMETER);
}
