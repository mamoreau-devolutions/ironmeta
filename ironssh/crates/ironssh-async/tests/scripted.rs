//! The client against servers that answer at awkward moments, or wrongly.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use core::pin::Pin;
use core::task::{Context, Poll};
use std::time::Duration;

use common::Compat;
use common::server::{PASSWORD, USER, config as server_config};
use ironssh_async::{
    ChannelEvent, Client, Config, Credentials, FileAttributes, HostKeyPolicy, NoNetwork, OpenFlags, SftpClient,
    StatusCode,
};
use ironssh_connector::{ChannelId, ConnectorError, ServerConfig, ServerConnector, ServerEvent};
use ironssh_sftp::{Hello, PacketReader, Request, Response, packet_type};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::sync::mpsc;

async fn connect<H>(handler: H) -> Client
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
    let config = Config::new(Credentials::password(USER, PASSWORD), HostKeyPolicy::AcceptAny);
    let stream = Compat(scripted(server_config(), handler));
    let (client, connection) = ironssh_async::connect(stream, config, &NoNetwork).await.unwrap();
    tokio::spawn(connection.run());
    client
}

/// A server that logs `user` / `secret` in and gives every event to `handler`. What the handler queued goes
/// out after the pause it returns, and nothing is read meanwhile.
fn scripted<H>(config: ServerConfig, mut handler: H) -> DuplexStream
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
    let (client_end, mut stream) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let mut server = ServerConnector::new(config).expect("server");
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            while let Some(event) = server.poll_event() {
                let pause = handler(&mut server, event);
                if !pause.is_zero() {
                    tokio::time::sleep(pause).await;
                }
            }
            if stream.write_all(&server.take_output()).await.is_err() {
                return;
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => match server.receive(&buf[..n]) {
                    Err(ConnectorError::Disconnected { .. }) => {
                        // What came right before the goodbye.
                        while let Some(event) = server.poll_event() {
                            handler(&mut server, event);
                        }
                        return;
                    }
                    result => result.expect("the client keeps to the protocol"),
                },
            }
        }
    });
    client_end
}

/// A handler that reports the channels the client closes.
fn report_closed() -> (
    impl FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
    mpsc::UnboundedReceiver<ChannelId>,
) {
    let (closed, closed_channels) = mpsc::unbounded_channel();
    let handler = move |server: &mut ServerConnector, event: ServerEvent| {
        match event {
            // The confirmation of the channel waits.
            ServerEvent::DirectTcpip { .. } => return Duration::from_secs(1),
            ServerEvent::TcpipForward { address, port } => {
                server
                    .open_forwarded(&address, port, "198.51.100.7", 5555)
                    .expect("open");
            }
            ServerEvent::Closed(channel) => {
                let _ = closed.send(channel);
            }
            _ => {}
        }
        Duration::ZERO
    };
    (handler, closed_channels)
}

/// Round 7 bug: the close of a channel whose `open` was given up was queued, but only written with the next
/// thing to send.
#[tokio::test]
async fn an_open_given_up_is_closed_at_once() {
    let (handler, mut closed) = report_closed();
    let client = connect(handler).await;
    let open = client.open_direct_tcpip("echo", 7, ("127.0.0.1", 1));
    assert!(tokio::time::timeout(Duration::from_millis(50), open).await.is_err());
    tokio::time::timeout(Duration::from_secs(60), closed.recv())
        .await
        .expect("the channel stays open")
        .expect("server");
}

/// Round 7 bug: connections a dropped listener had not accepted stayed open for good.
#[tokio::test]
async fn unaccepted_connections_of_a_dropped_listener_are_closed() {
    let (handler, mut closed) = report_closed();
    let client = connect(handler).await;
    let listener = client.forward_remote("127.0.0.1", 0).await.expect("forward");
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(listener);
    tokio::time::timeout(Duration::from_secs(60), closed.recv())
        .await
        .expect("the connection stays open")
        .expect("server");
}

fn status(code: StatusCode) -> Response {
    Response::Status {
        code,
        message: String::new(),
        language_tag: String::new(),
    }
}

/// An SFTP session whose requests get the reply, request number offset and pause `answer` gives.
async fn sftp<A>(mut answer: A) -> (SftpClient, mpsc::UnboundedReceiver<Request>)
where
    A: FnMut(&Request) -> (Response, u32, Duration) + Send + 'static,
{
    let (seen, requests) = mpsc::unbounded_channel();
    let mut reader = PacketReader::new();
    let mut started = false;
    let client = connect(move |server, event| {
        let ServerEvent::Data { channel, data } = event else {
            return Duration::ZERO;
        };
        reader.push(&data);
        let mut pause = Duration::ZERO;
        while let Some(packet) = reader.next_packet().unwrap() {
            let reply = if started {
                let (id, request) = Request::decode_packet(&packet).unwrap();
                let (response, offset, wait) = answer(&request);
                pause += wait;
                let _ = seen.send(request);
                response.encode_packet(id + offset)
            } else {
                started = true;
                Hello::init().encode_packet(packet_type::VERSION)
            };
            // The client may have closed the channel.
            let _ = server.send_data(channel, &reply.unwrap());
        }
        pause
    })
    .await;
    (client.sftp().await.unwrap(), requests)
}

/// The next request, which must come soon.
async fn next(requests: &mut mpsc::UnboundedReceiver<Request>) -> Request {
    tokio::time::timeout(Duration::from_secs(60), requests.recv())
        .await
        .expect("no request")
        .unwrap()
}

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_secs(1);

/// Round 7 bug: a read reply with more than was asked for corrupted the file's data.
#[tokio::test]
async fn a_read_reply_that_is_too_long_is_an_error() {
    let (sftp, _requests) = sftp(|request| {
        let response = match request {
            Request::Open { .. } => Response::Handle(b"h".to_vec()),
            Request::Read { offset: 0, len, .. } => Response::Data(vec![0; *len as usize + 1]),
            Request::Read { .. } => status(StatusCode::EOF),
            _ => status(StatusCode::OK),
        };
        (response, 0, Duration::ZERO)
    })
    .await;
    sftp.read_file("/f").await.expect_err("too much data");
}

/// Round 7 bug: a read reply without data was asked for again, forever.
#[tokio::test]
async fn an_empty_read_reply_is_an_error() {
    let (sftp, _requests) = sftp(|request| {
        let response = match request {
            Request::Open { .. } => Response::Handle(b"h".to_vec()),
            Request::Read { .. } => Response::Data(Vec::new()),
            _ => status(StatusCode::OK),
        };
        (response, 0, Duration::ZERO)
    })
    .await;
    tokio::time::timeout(Duration::from_secs(60), sftp.read_file("/f"))
        .await
        .expect("the client asks forever")
        .expect_err("no data");
}

/// Round 7 bug: a reply to no request was kept for good, and the call waited on.
#[tokio::test]
async fn a_reply_to_an_unknown_request_is_an_error() {
    let (sftp, _requests) = sftp(|_| (status(StatusCode::OK), 7, Duration::ZERO)).await;
    tokio::time::timeout(Duration::from_secs(60), sftp.mkdir("/d"))
        .await
        .expect("the client waits on")
        .expect_err("a reply to an unknown request");
}

/// Round 7 bug: the handle of an `open` or a listing given up (a timeout) stayed open on the server.
#[tokio::test]
async fn handles_of_calls_given_up_are_closed() {
    let (sftp, mut requests) = sftp(|request| match request {
        Request::Open { .. } => (Response::Handle(b"file".to_vec()), 0, LONG),
        Request::Opendir { .. } => (Response::Handle(b"directory".to_vec()), 0, Duration::ZERO),
        Request::Readdir { .. } => (status(StatusCode::EOF), 0, LONG),
        Request::Stat { .. } => (Response::Attrs(FileAttributes::default()), 0, Duration::ZERO),
        _ => (status(StatusCode::OK), 0, Duration::ZERO),
    })
    .await;
    let open = tokio::time::timeout(SHORT, sftp.open("/f", OpenFlags::READ)).await;
    assert!(open.is_err());
    // This call reads the late reply, and the next one closes its handle.
    sftp.stat("/").await.unwrap();
    sftp.stat("/").await.unwrap();
    assert!(matches!(next(&mut requests).await, Request::Open { .. }));
    assert!(matches!(next(&mut requests).await, Request::Stat { .. }));
    let handle = b"file".to_vec();
    assert_eq!(next(&mut requests).await, Request::Close { handle });
    assert!(matches!(next(&mut requests).await, Request::Stat { .. }));

    let list = tokio::time::timeout(SHORT, sftp.read_dir("/")).await;
    assert!(list.is_err());
    sftp.stat("/").await.unwrap();
    assert!(matches!(next(&mut requests).await, Request::Opendir { .. }));
    assert!(matches!(next(&mut requests).await, Request::Readdir { .. }));
    let handle = b"directory".to_vec();
    assert_eq!(next(&mut requests).await, Request::Close { handle });
}

/// The `close` of a file that was given up while it waited for another call to end sent nothing, and nothing else closed
/// the file.
#[tokio::test]
async fn a_close_given_up_closes_the_file_all_the_same() {
    use futures_util::FutureExt as _;

    let (sftp, mut requests) = sftp(|request| match request {
        Request::Open { .. } => (Response::Handle(b"file".to_vec()), 0, Duration::ZERO),
        Request::Stat { .. } => (Response::Attrs(FileAttributes::default()), 0, Duration::ZERO),
        _ => (status(StatusCode::OK), 0, Duration::ZERO),
    })
    .await;
    let file = sftp.open("/f", OpenFlags::READ).await.unwrap();
    {
        let mut stat = core::pin::pin!(sftp.stat("/"));
        assert!(stat.as_mut().now_or_never().is_none());
        assert!(file.close().now_or_never().is_none());
        stat.await.unwrap();
    }
    sftp.stat("/").await.unwrap();
    assert!(matches!(next(&mut requests).await, Request::Open { .. }));
    assert!(matches!(next(&mut requests).await, Request::Stat { .. }));
    let handle = b"file".to_vec();
    assert_eq!(next(&mut requests).await, Request::Close { handle });
}

/// What was written during a key exchange goes out once it ends: a client that disconnected meanwhile dropped it.
#[tokio::test]
async fn a_disconnect_during_a_key_exchange_keeps_what_was_written() {
    use futures_util::FutureExt as _;

    for disconnects in [true, false] {
        let (report, mut reports) = mpsc::unbounded_channel();
        let client = connect(move |_, event| {
            if let ServerEvent::Data { data, .. } = event {
                let _ = report.send(data);
            }
            Duration::ZERO
        })
        .await;
        let channel = client.open_direct_tcpip("echo", 7, ("127.0.0.1", 1)).await.unwrap();
        // The connection takes all of them before it reads the server's answer to the first.
        assert!(client.rekey().now_or_never().is_none());
        assert!(channel.write(b"last words").now_or_never().is_none());
        if disconnects {
            assert!(client.disconnect().now_or_never().is_none());
        } else {
            drop(channel);
            drop(client);
        }
        let received = tokio::time::timeout(Duration::from_secs(60), reports.recv())
            .await
            .unwrap();
        assert_eq!(received.as_deref(), Some(&b"last words"[..]), "{disconnects}");
    }
}

/// With a timer, a disconnect waits for a full window of the server, unless nothing happens for five seconds.
#[tokio::test(start_paused = true)]
async fn a_disconnect_with_a_timer_waits_for_the_window_of_the_server() {
    // More than a window, though not so much that the writer waits.
    const LENGTH: usize = 1_200_000;
    const WINDOW: usize = 1 << 20;

    for opened in [true, false] {
        let (report, mut reports) = mpsc::unbounded_channel();
        let mut config = server_config();
        config.auto_window_adjust = false;
        let mut received = 0;
        let stream = scripted(config, move |server, event| {
            let ServerEvent::Data { channel, data } = event else {
                return Duration::ZERO;
            };
            let full = received < WINDOW && received + data.len() >= WINDOW;
            received += data.len();
            let _ = report.send(received);
            if full && opened {
                // Long after the client left.
                server.consume(channel, received).unwrap();
                return Duration::from_secs(3);
            }
            Duration::ZERO
        });
        let config = Config::new(Credentials::password(USER, PASSWORD), HostKeyPolicy::AcceptAny);
        let (client, connection) = ironssh_async::connect(Compat(stream), config, &NoNetwork)
            .await
            .unwrap();
        let running = tokio::spawn(connection.run_with_timer(tokio::time::sleep));
        let channel = client.open_direct_tcpip("echo", 7, ("127.0.0.1", 1)).await.unwrap();
        channel.write(&vec![b'x'; LENGTH]).await.unwrap();
        let start = tokio::time::Instant::now();
        client.disconnect().await.unwrap();
        running.await.unwrap().unwrap();
        let mut received = 0;
        while let Some(length) = reports.recv().await {
            received = length;
        }
        assert_eq!(received, if opened { LENGTH } else { WINDOW });
        let elapsed = start.elapsed().as_secs();
        assert!(
            if opened {
                elapsed == 3
            } else {
                (5..=6).contains(&elapsed)
            },
            "{elapsed}"
        );
    }
}

/// Round 18 bug: when the call that closes dropped files was given up, only the first of them was closed.
#[tokio::test]
async fn every_dropped_file_is_closed() {
    let (sftp, mut requests) = sftp(|request| match request {
        Request::Open { path, .. } => (Response::Handle(path.clone().into_bytes()), 0, Duration::ZERO),
        Request::Stat { .. } => (Response::Attrs(FileAttributes::default()), 0, Duration::ZERO),
        _ => (status(StatusCode::OK), 0, Duration::ZERO),
    })
    .await;
    let mut files = Vec::new();
    for path in ["1", "2", "3"] {
        files.push(sftp.open(path, OpenFlags::READ).await.unwrap());
    }
    drop(files);
    assert!(futures_util::FutureExt::now_or_never(sftp.stat("/")).is_none());
    sftp.stat("/").await.unwrap();
    let mut closed = Vec::new();
    loop {
        match next(&mut requests).await {
            Request::Close { handle } => closed.push(handle),
            Request::Stat { .. } => break,
            _ => {}
        }
    }
    closed.sort();
    assert_eq!(closed, [b"1", b"2", b"3"]);
}

/// Round 18 bug: a server that ends a listing with an answer without names was asked again forever.
#[tokio::test]
async fn an_answer_without_names_ends_a_listing() {
    let (sftp, _requests) = sftp(|request| {
        let response = match request {
            Request::Opendir { .. } => Response::Handle(b"d".to_vec()),
            Request::Readdir { .. } => Response::Name(Vec::new()),
            _ => status(StatusCode::OK),
        };
        (response, 0, Duration::ZERO)
    })
    .await;
    let entries = tokio::time::timeout(Duration::from_secs(60), sftp.read_dir("/"))
        .await
        .expect("asked again forever")
        .unwrap();
    assert!(entries.is_empty());
}

/// Round 18 bug: writing past the last offset there is panicked, or wrapped around to the start of the file.
#[tokio::test]
async fn a_write_past_the_last_offset_fails() {
    let (sftp, mut requests) = sftp(|request| {
        let response = match request {
            Request::Open { .. } => Response::Handle(b"f".to_vec()),
            _ => status(StatusCode::OK),
        };
        (response, 0, Duration::ZERO)
    })
    .await;
    let file = sftp.open("/f", OpenFlags::WRITE).await.unwrap();
    file.write_all(u64::MAX - 1000, &[0; 40 * 1024])
        .await
        .expect_err("no such offset");
    file.close().await.unwrap();
    assert!(matches!(next(&mut requests).await, Request::Open { .. }));
    assert!(matches!(next(&mut requests).await, Request::Close { .. }));
}

/// Round 9 bug: a channel or a forward whose answer had come when the call waiting for it was dropped stayed
/// open for good.
#[tokio::test]
async fn an_answer_nobody_takes() {
    let (cancelled, mut cancels) = mpsc::unbounded_channel();
    let (closed, mut closes) = mpsc::unbounded_channel();
    let client = connect(move |_, event| {
        match event {
            ServerEvent::CancelTcpipForward { .. } => {
                let _ = cancelled.send(());
            }
            ServerEvent::Closed(_) => {
                let _ = closed.send(());
            }
            _ => {}
        }
        Duration::ZERO
    })
    .await;
    let mut context = Context::from_waker(core::task::Waker::noop());
    let mut open = Box::pin(client.open_direct_tcpip("echo", 7, ("127.0.0.1", 1)));
    assert!(open.as_mut().poll(&mut context).is_pending());
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(open);
    tokio::time::timeout(Duration::from_secs(60), closes.recv())
        .await
        .expect("the channel stays open");
    let mut forward = Box::pin(client.forward_remote("127.0.0.1", 0));
    assert!(forward.as_mut().poll(&mut context).is_pending());
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(forward);
    tokio::time::timeout(Duration::from_secs(60), cancels.recv())
        .await
        .expect("the forward stays");
}

/// Round 14 bug: once its handles were gone, the client wrote its last output without reading, so with a server
/// that writes before it reads again, each waited for the other for good.
#[tokio::test]
async fn the_end_of_a_connection_waits_for_nobody() {
    // Less than what goes each way at once.
    let (client_end, mut stream) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut server = ServerConnector::new(server_config()).expect("server");
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            while let Some(event) = server.poll_event() {
                if let ServerEvent::Exec { channel, .. } = event {
                    server.send_data(channel, &vec![0; 1 << 20]).expect("data");
                }
            }
            if stream.write_all(&server.take_output()).await.is_err() {
                return;
            }
            match stream.read(&mut buf).await {
                Ok(n) if n > 0 && server.receive(&buf[..n]).is_ok() => {}
                _ => return,
            }
        }
    });
    let config = Config::new(Credentials::password(USER, PASSWORD), HostKeyPolicy::AcceptAny);
    let (client, connection) = ironssh_async::connect(Compat(client_end), config, &NoNetwork)
        .await
        .unwrap();
    let running = tokio::spawn(connection.run());
    let mut channel = client.open_session().await.unwrap();
    channel.exec("cat").await.unwrap();
    channel.write(&vec![0; 1 << 19]).await.unwrap();
    drop(channel);
    drop(client);
    tokio::time::timeout(Duration::from_secs(60), running)
        .await
        .expect("still running")
        .unwrap()
        .unwrap();
}

/// Writes to `stream` whatever `next` gives, reading nothing, until the peer takes no more for a second, or `most` bytes.
async fn flood(stream: &mut DuplexStream, most: usize, mut next: impl FnMut() -> Vec<u8>) -> usize {
    let mut taken = 0;
    while taken < most {
        let output = next();
        match tokio::time::timeout(Duration::from_secs(1), stream.write_all(&output)).await {
            Ok(written) => written.unwrap(),
            Err(_) => break,
        }
        taken += output.len();
    }
    taken
}

/// The answers to a server that asks and reads nothing filled the memory of the client.
#[tokio::test]
async fn answers_a_server_does_not_read_are_bounded() {
    const MOST: usize = 24 << 20;

    let mut server_config = server_config();
    server_config.rekey_after_bytes = None;
    let (client_end, mut stream) = tokio::io::duplex(256 * 1024);
    let server = tokio::spawn(async move {
        let mut server = ServerConnector::new(server_config).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        while !server.is_authenticated() {
            let n = stream.read(&mut buf).await.unwrap();
            server.receive(&buf[..n]).unwrap();
            stream.write_all(&server.take_output()).await.unwrap();
        }
        let request = ironssh_pdu::encode_vec(&ironssh_pdu::Message::GlobalRequest(ironssh_pdu::GlobalRequest {
            want_reply: true,
            request: ironssh_pdu::GlobalRequestKind::Other {
                name: "x".to_owned(),
                data: Vec::new(),
            },
        }))
        .unwrap();
        flood(&mut stream, MOST, || {
            for _ in 0..1000 {
                server.send_payload(&request).unwrap();
            }
            server.take_output()
        })
        .await
    });
    let mut config = Config::new(Credentials::password(USER, PASSWORD), HostKeyPolicy::AcceptAny);
    config.rekey_after_bytes = None;
    let (_client, connection) = ironssh_async::connect(Compat(client_end), config, &NoNetwork)
        .await
        .unwrap();
    tokio::spawn(connection.run());
    let taken = server.await.unwrap();
    assert!(taken < MOST, "the client took {taken} bytes");
}

/// A slow link to the server: it takes a little, then nothing for a while.
struct SlowWrites {
    stream: DuplexStream,
    pause: Pin<Box<tokio::time::Sleep>>,
}

impl SlowWrites {
    fn new(stream: DuplexStream) -> Self {
        Self {
            stream,
            pause: Box::pin(tokio::time::sleep(Duration::ZERO)),
        }
    }
}

impl AsyncRead for SlowWrites {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SlowWrites {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        core::task::ready!(self.pause.as_mut().poll(cx));
        let written = core::task::ready!(Pin::new(&mut self.stream).poll_write(cx, &buf[..buf.len().min(4096)]));
        self.pause
            .as_mut()
            .reset(tokio::time::Instant::now() + Duration::from_millis(20));
        Poll::Ready(written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A server that says nothing until it has [`UPLOAD`] bytes, which takes a few seconds over [`SlowWrites`]: of
/// the paused time of the test, which goes on once every task waits.
fn patient_server() -> SlowWrites {
    let mut received = 0;
    SlowWrites::new(scripted(server_config(), move |server, event| {
        if let ServerEvent::Data { channel, data } = event {
            received += data.len();
            if received == UPLOAD {
                server.send_data(channel, b"done").unwrap();
            }
        }
        Duration::ZERO
    }))
}

const UPLOAD: usize = 900_000;

fn with_keepalives(most: u32) -> Config {
    let mut config = Config::new(Credentials::password(USER, PASSWORD), HostKeyPolicy::AcceptAny);
    config.keepalive_count_max = most;
    config
}

/// Round 20 bug: the keepalives waited behind the data on a slow link, and counted as unanswered meanwhile.
#[tokio::test(start_paused = true)]
async fn keepalives_during_a_slow_upload() {
    let (client, connection) = ironssh_async::connect(Compat(patient_server()), with_keepalives(3), &NoNetwork)
        .await
        .unwrap();
    tokio::spawn(connection.run());
    let mut channel = client.open_session().await.unwrap();
    channel.exec("sink").await.unwrap();
    channel.write(&vec![0; UPLOAD]).await.unwrap();
    let mut answer = core::pin::pin!(tokio::time::timeout(Duration::from_secs(120), channel.next_event()));
    let event = loop {
        tokio::select! {
            event = &mut answer => break event.expect("an answer"),
            () = tokio::time::sleep(Duration::from_millis(400)) => client.keepalive().await.expect("the server is there"),
        }
    };
    assert_eq!(event, Some(ChannelEvent::Data(b"done".to_vec())));
}

/// Round 20 bug: the keepalives that a server owed counted against it, however much else it sent since.
#[tokio::test(start_paused = true)]
async fn a_server_that_sends_is_there() {
    let (client_end, mut stream) = tokio::io::duplex(256 * 1024);
    let (more, mut wanted) = mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        let mut server = ServerConnector::new(server_config()).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let channel = 'started: loop {
            while let Some(event) = server.poll_event() {
                if let ServerEvent::Exec { channel, .. } = event {
                    break 'started channel;
                }
            }
            stream.write_all(&server.take_output()).await.unwrap();
            let n = stream.read(&mut buf).await.unwrap();
            server.receive(&buf[..n]).unwrap();
        };
        // From now on it only sends.
        loop {
            server.send_data(channel, b"more").unwrap();
            stream.write_all(&server.take_output()).await.unwrap();
            if wanted.recv().await.is_none() {
                return;
            }
        }
    });
    let (client, connection) = ironssh_async::connect(Compat(client_end), with_keepalives(2), &NoNetwork)
        .await
        .unwrap();
    tokio::spawn(connection.run());
    let mut channel = client.open_session().await.unwrap();
    channel.exec("busy").await.unwrap();
    for _ in 0..6 {
        let event = tokio::time::timeout(Duration::from_secs(60), channel.next_event()).await;
        assert_eq!(event.unwrap(), Some(ChannelEvent::Data(b"more".to_vec())));
        client.keepalive().await.expect("the server is there");
        more.send(()).unwrap();
    }
}

/// A stream that nothing can be written to; what the peer sent before it left can still be read.
struct Unwritable(DuplexStream);

impl AsyncRead for Unwritable {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Unwritable {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Round 20 bug: with the failed write went what the server had said before it hung up, such as why.
#[tokio::test]
async fn a_failed_write_leaves_the_reason_of_a_refusal() {
    let (stream, mut server) = tokio::io::duplex(4096);
    let mut payload = vec![1, 0, 0, 0, 12];
    for text in ["too many connections", ""] {
        payload.extend(u32::try_from(text.len()).unwrap().to_be_bytes());
        payload.extend(text.as_bytes());
    }
    let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
    let mut hello = b"SSH-2.0-busy\r\n".to_vec();
    hello.extend(u32::try_from(1 + payload.len() + padding).unwrap().to_be_bytes());
    hello.push(u8::try_from(padding).unwrap());
    hello.extend(payload);
    hello.extend(vec![0; padding]);
    server.write_all(&hello).await.unwrap();
    drop(server);
    let error = ironssh_async::connect(Compat(Unwritable(stream)), with_keepalives(3), &NoNetwork)
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("too many connections"), "{error}");
}

/// Round 20 bug: an empty name, joined to its directory, is that directory again, so that a walk never ended.
#[tokio::test]
async fn an_empty_listed_name_is_an_error() {
    let (sftp, _requests) = sftp(|request| {
        let response = match request {
            Request::Opendir { .. } => Response::Handle(b"d".to_vec()),
            Request::Readdir { .. } => Response::Name(vec![ironssh_sftp::NameEntry {
                filename: String::new().into(),
                longname: String::new(),
                attrs: FileAttributes::default(),
            }]),
            _ => status(StatusCode::OK),
        };
        (response, 0, Duration::ZERO)
    })
    .await;
    let listed = tokio::time::timeout(Duration::from_secs(20), sftp.read_dir("/")).await;
    assert!(listed.expect("listed forever").is_err());
}

/// A server that opens a large window and then reads slowly, or not at all: what the application wrote went to the memory, as
/// only what waits for a window held it back.
#[tokio::test]
async fn a_large_window_does_not_take_all_that_is_written() {
    let client = connect(|server, event| match event {
        ServerEvent::Exec { .. } => {
            let adjust = ironssh_pdu::ChannelWindowAdjust {
                recipient_channel: 0,
                bytes_to_add: 0x7000_0000,
            };
            let adjust = ironssh_pdu::Message::ChannelWindowAdjust(adjust);
            server.send_payload(&ironssh_pdu::encode_vec(&adjust).unwrap()).unwrap();
            Duration::ZERO
        }
        ServerEvent::Data { .. } => Duration::from_secs(3600),
        _ => Duration::ZERO,
    })
    .await;
    let mut channel = client.open_session().await.unwrap();
    channel.exec("sink").await.unwrap();
    let data = vec![0; 64 * 1024];
    let mut written = 0;
    // 32 MB.
    while written < 512 {
        match tokio::time::timeout(Duration::from_secs(3), channel.write(&data)).await {
            Ok(result) => result.unwrap(),
            Err(_) => break,
        }
        written += 1;
    }
    assert!((10..100).contains(&written), "{written} writes");
}

/// Only `read_to_end` checked the answers to its reads. More data than asked for overran the buffer of a caller of `read`, and
/// an answer without data had it ask for the same part forever.
#[tokio::test]
async fn a_read_answered_with_another_size_fails() {
    for size in [0, 11] {
        let (sftp, _requests) = sftp(move |request| {
            let answer = match request {
                Request::Open { .. } => Response::Handle(b"f".to_vec()),
                Request::Read { .. } => Response::Data(vec![0; size]),
                _ => status(StatusCode::OK),
            };
            (answer, 0, Duration::ZERO)
        })
        .await;
        let file = sftp.open("/f", OpenFlags::READ).await.unwrap();
        file.read(0, 10).await.expect_err("another size");
    }
}
