//! The client and the proxy against servers that answer at awkward moments.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use core::pin::Pin;
use core::task::{Context, Poll};
use std::time::Duration;

use ironssh_connector::{
    AuthAttempt, ChannelId, ClientConnector, ConnectorError, Event, ServerConfig, ServerConnector, ServerEvent,
};
use ironssh_pdu::{ChannelRequestKind, GlobalRequestKind};
use ironssh_sftp::{Hello, PacketReader, Request, Response, StatusCode, packet_type};
use ironssh_tokio::proxy::{ProxyFilter, Upstream, relay};
use ironssh_tokio::{AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, SftpClient};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};
use tokio::sync::mpsc;

fn server_config() -> ServerConfig {
    let mut config = common::server_config(&[]);
    config.allow_tcpip_forward = true;
    config.direct_tcpip_targets.push(("echo".to_owned(), 7));
    config
}

async fn connect<H>(handler: H) -> Client
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
    Client::connect_stream(scripted(server_config(), handler), common::injected_config())
        .await
        .expect("login")
}

/// A server that logs `user` / `secret` in and gives every event to `handler`. What the handler queued goes
/// out after the pause it returns, and nothing is read meanwhile.
fn scripted<H>(config: ServerConfig, handler: H) -> DuplexStream
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
    let (client_end, stream) = tokio::io::duplex(256 * 1024);
    serve_scripted(stream, config, handler);
    client_end
}

/// The same on a stream.
fn serve_scripted<S, H>(mut stream: S, config: ServerConfig, mut handler: H)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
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
    let open = client.open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into());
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

fn alice() -> Config {
    let mut config = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

/// A connector driven by hand: it answers only when the test lets it.
struct SlowClient {
    connector: ClientConnector,
    stream: DuplexStream,
}

impl SlowClient {
    /// Logs in to `proxy`.
    async fn login(stream: DuplexStream, config: Config) -> Self {
        let mut client = Self {
            connector: ClientConnector::new(config).unwrap(),
            stream,
        };
        client.wait(|event| matches!(event, Event::Authenticated)).await;
        client
    }

    async fn send(&mut self) {
        let output = self.connector.take_output();
        self.stream.write_all(&output).await.unwrap();
    }

    /// Exchanges bytes until an event fits.
    async fn wait(&mut self, mut fits: impl FnMut(&Event) -> bool) -> Event {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            while let Some(event) = self.connector.poll_event() {
                if fits(&event) {
                    return event;
                }
            }
            self.send().await;
            let n = tokio::time::timeout(Duration::from_secs(60), self.stream.read(&mut buf))
                .await
                .expect("an answer")
                .unwrap();
            assert_ne!(n, 0, "the proxy ended the session");
            self.connector.receive(&buf[..n]).unwrap();
        }
    }

    async fn open_session(&mut self) -> ChannelId {
        let id = self.connector.open_session().unwrap();
        self.wait(|event| *event == Event::ChannelOpened(id)).await;
        id
    }
}

/// A proxy in front of a scripted server.
fn proxied<H>(handler: H) -> (DuplexStream, std::sync::Arc<std::sync::Mutex<common::ProxyLog>>)
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
    proxied_to(server_config(), handler)
}

/// [`proxied`], with the scripted server's configuration.
fn proxied_to<H>(config: ServerConfig, handler: H) -> (DuplexStream, std::sync::Arc<std::sync::Mutex<common::ProxyLog>>)
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> Duration + Send + 'static,
{
    let log = std::sync::Arc::new(std::sync::Mutex::new(common::ProxyLog::default()));
    let handler = std::sync::Mutex::new(Some(handler));
    let filter = common::TestFilter {
        log: std::sync::Arc::clone(&log),
        alice_key: None,
        upstream: Box::new(move || {
            let handler = handler.lock().unwrap().take()?;
            Some(Upstream::new(
                Box::new(scripted(config.clone(), handler)),
                common::injected_config(),
            ))
        }),
        recorders: std::collections::HashMap::new(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
    (client_end, log)
}

/// Round 7 bug: output from the server for a channel the client had just closed ended the whole session (or
/// went to a newer channel, which had got the number of the closed one).
#[tokio::test]
async fn late_output_of_a_closed_channel() {
    let (stream, _log) = proxied(|server, event| {
        let ServerEvent::Exec { channel, .. } = event else {
            return Duration::ZERO;
        };
        server.send_data(channel, b"late").unwrap();
        server.exit_status(channel, 0).unwrap();
        Duration::from_secs(1)
    });
    let mut client = SlowClient::login(stream, alice()).await;
    let first = client.open_session().await;
    client.connector.exec(first, "slow").unwrap();
    client.send().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.connector.close_channel(first).unwrap();
    let second = client.connector.open_session().unwrap();
    let event = client
        .wait(|event| matches!(event, Event::ChannelData { .. }) || *event == Event::ChannelOpened(second))
        .await;
    assert_eq!(event, Event::ChannelOpened(second));
    client.send().await;
    let late = client.wait(|event| !matches!(event, Event::ChannelClosed(_)));
    let late = tokio::time::timeout(Duration::from_millis(500), late).await;
    assert!(late.is_err(), "{late:?}");
}

/// Round 7 bug: a request of the client's crossing the server's close of that channel ended the session.
#[tokio::test]
async fn a_request_crossing_the_servers_close() {
    let (stream, _log) = proxied(|server, event| {
        if let ServerEvent::Exec { channel, .. } = event {
            server.close(channel).unwrap();
        }
        Duration::ZERO
    });
    let mut client = SlowClient::login(stream, alice()).await;
    let channel = client.open_session().await;
    client.connector.exec(channel, "brief").unwrap();
    client.send().await;
    // The close is on its way here, unread.
    tokio::time::sleep(Duration::from_millis(200)).await;
    client
        .connector
        .channel_request(
            channel,
            ChannelRequestKind::WindowChange {
                width_chars: 100,
                height_rows: 40,
                width_pixels: 0,
                height_pixels: 0,
            },
            false,
        )
        .unwrap();
    client.open_session().await;
}

/// Round 7 bug: a channel from the server that the server closed before the client refused it was never
/// reported closed to the filter while the session lasted.
#[tokio::test]
async fn a_refused_channel_the_server_closed_already() {
    let (stream, log) = proxied(|server, event| {
        if let ServerEvent::TcpipForward { address, port } = event {
            let channel = server.open_forwarded(&address, port, "198.51.100.7", 5555).unwrap();
            server.close(channel).unwrap();
        }
        Duration::ZERO
    });
    let mut config = alice();
    // Every channel from the server is refused.
    config.max_channels = 0;
    let mut client = SlowClient::login(stream, config).await;
    client.connector.tcpip_forward("127.0.0.1", 0).unwrap();
    client.send().await;
    // The proxy sees the server's close before the client's refusal.
    tokio::time::sleep(Duration::from_millis(200)).await;
    client
        .wait(|event| matches!(event, Event::GlobalRequestResult { .. }))
        .await;
    client.send().await;
    for _ in 0..2000 {
        if log.lock().unwrap().closed == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the filter never hears of the close");
}

/// Round 7 bug: what `sftp-server` writes to its standard error was read as part of its responses, which
/// hid every response from the filter (or held the proxy's own refusals back for good).
#[tokio::test]
async fn standard_error_is_not_sftp() {
    let mut reader = PacketReader::new();
    let mut started = false;
    let (stream, log) = proxied(move |server, event| {
        match event {
            ServerEvent::Subsystem { channel, .. } => server.send_stderr(channel, b"debug1: start\n").unwrap(),
            ServerEvent::Data { channel, data } => {
                reader.push(&data);
                while let Some(packet) = reader.next_packet().unwrap() {
                    let reply = if started {
                        let (id, _) = Request::decode_packet(&packet).unwrap();
                        Response::Status {
                            code: StatusCode::NO_SUCH_FILE,
                            message: String::new(),
                            language_tag: String::new(),
                        }
                        .encode_packet(id)
                    } else {
                        started = true;
                        Hello::init().encode_packet(packet_type::VERSION)
                    };
                    server.send_data(channel, &reply.unwrap()).unwrap();
                }
            }
            _ => {}
        }
        Duration::ZERO
    });
    let client = Client::connect_stream(stream, alice()).await.unwrap();
    let sftp: SftpClient = client.sftp().await.unwrap();
    sftp.stat("/x").await.expect_err("no such file");
    assert_eq!(log.lock().unwrap().sftp_responses, 1);
}

/// Holds what is written until a flush ends, which takes a while.
struct SlowFlush {
    stream: DuplexStream,
    held: Vec<u8>,
    flushing: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for SlowFlush {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SlowFlush {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.held.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.held.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let timer = this
            .flushing
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(30))));
        core::task::ready!(timer.as_mut().poll(cx));
        while !this.held.is_empty() {
            let n = core::task::ready!(Pin::new(&mut this.stream).poll_write(cx, &this.held))?;
            this.held.drain(..n);
        }
        this.flushing = None;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Round 7 bug: a flush of the relay's cut short by anything else happening was never taken up again, so on a
/// TLS or WebSocket stream the last bytes could stay behind.
#[tokio::test]
async fn an_interrupted_flush_is_taken_up_again() {
    let filter = common::TestFilter {
        log: std::sync::Arc::default(),
        alice_key: None,
        upstream: Box::new(|| {
            Some(Upstream::new(
                Box::new(common::spawn_server(server_config())),
                common::injected_config(),
            ))
        }),
        recorders: std::collections::HashMap::new(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    let proxy_end = SlowFlush {
        stream: proxy_end,
        held: Vec::new(),
        flushing: None,
    };
    tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
    let client = Client::connect_stream(client_end, alice()).await.unwrap();
    let mut busy = client.open_session().await.unwrap();
    // Requests without an answer keep the relay reading.
    let noise = tokio::spawn(async move {
        loop {
            busy.window_change(80, 24).await.unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    });
    let output = tokio::time::timeout(Duration::from_secs(60), client.exec("echo flushed"))
        .await
        .expect("the output stays in the buffer")
        .unwrap();
    assert_eq!(output.stdout, b"flushed\n");
    noise.abort();
}

/// Round 7 bug: the client stopped reading while it flushed, so on a buffered stream a server that writes
/// before it reads on and the client waited for each other.
#[tokio::test]
async fn a_flush_does_not_stop_the_reading() {
    let (client_end, server_end) = tokio::io::duplex(16 * 1024);
    tokio::spawn(common::serve(server_end, server_config()));
    let stream = tokio::io::BufStream::with_capacity(1024, 1 << 20, client_end);
    let client = Client::connect_stream(stream, common::injected_config()).await.unwrap();
    let mut channel = client.open_session().await.unwrap();
    channel.exec("cat").await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
    let input = vec![b'x'; 1_500_000];
    let expected = input.len();
    let writing = tokio::spawn(async move {
        writer.write_all(&input).await.unwrap();
        writer
    });
    let mut echoed = vec![0u8; expected];
    tokio::time::timeout(Duration::from_secs(60), reader.read_exact(&mut echoed))
        .await
        .expect("both sides wait")
        .unwrap();
    writing.await.unwrap();
}

/// A proxy in front of a server that takes every login and channel, and leaves the requests to `handler`.
fn proxied_to_delegate<H>(mut handler: H) -> DuplexStream
where
    H: FnMut(&mut ServerConnector, ServerEvent) + Send + 'static,
{
    let mut config = server_config();
    config.delegate = true;
    proxied_to(config, move |server, event| {
        match event {
            ServerEvent::AuthRequest { .. } => server.accept_auth().unwrap(),
            ServerEvent::ChannelOpenRequest { channel, .. } => server.accept_channel(channel).unwrap(),
            event => handler(server, event),
        }
        Duration::ZERO
    })
    .0
}

/// Round 8 bug: once the client had asked for the `sftp` subsystem, the channel was read as SFTP even when the
/// server had refused it, and closed as soon as something else ran on it.
#[tokio::test]
async fn a_refused_sftp_subsystem_leaves_the_channel_usable() {
    let stream = proxied_to_delegate(|server, event| match event {
        ServerEvent::ChannelRequest { channel, request, .. } => {
            let exec = matches!(request, ChannelRequestKind::Exec { .. });
            server.request_reply(channel, exec).unwrap();
        }
        ServerEvent::Data { channel, data } => server.send_data(channel, &data).unwrap(),
        _ => {}
    });
    let mut client = SlowClient::login(stream, alice()).await;
    let channel = client.open_session().await;
    let subsystem = ChannelRequestKind::Subsystem {
        name: "sftp".to_owned(),
    };
    client.connector.channel_request(channel, subsystem, true).unwrap();
    let refused = Event::ChannelRequestResult {
        channel,
        success: false,
    };
    client.wait(|event| *event == refused).await;
    client.connector.exec(channel, "cat").unwrap();
    client.connector.send_data(channel, b"plain text, no SFTP").unwrap();
    let event = client
        .wait(|event| matches!(event, Event::ChannelData { .. } | Event::ChannelClosed(_)))
        .await;
    assert_eq!(
        event,
        Event::ChannelData {
            channel,
            data: b"plain text, no SFTP".to_vec()
        }
    );
}

/// A server that takes `tcpip-forward` and connects to it at once, reporting `reported` as the address.
fn forwarding(reported: &'static str) -> DuplexStream {
    proxied_to_delegate(move |server, event| {
        if let ServerEvent::GlobalRequest { request, want_reply } = event
            && let GlobalRequestKind::TcpipForward { port_to_bind, .. } = request
        {
            if want_reply {
                server.global_reply(Some(Vec::new())).unwrap();
            }
            server.add_forward(reported, port_to_bind);
            server
                .open_forwarded(reported, port_to_bind, "198.51.100.7", 5555)
                .unwrap();
        }
    })
}

/// Round 8 bug: the proxy refused the connections of a remote forward when the server reported another form
/// of the address than the client had asked for.
#[tokio::test]
async fn a_forward_reported_under_another_address() {
    let mut client = SlowClient::login(forwarding("0.0.0.0"), alice()).await;
    client.connector.tcpip_forward("", 8022).unwrap();
    client
        .wait(|event| matches!(event, Event::ForwardedChannelOpened { .. }))
        .await;
}

/// Round 8 bug: a remote forward asked for without a reply was unknown to the proxy and to the client, which
/// refused its connections.
#[tokio::test]
async fn a_forward_without_a_reply() {
    let mut client = SlowClient::login(forwarding("127.0.0.1"), alice()).await;
    let request = GlobalRequestKind::TcpipForward {
        address_to_bind: "127.0.0.1".to_owned(),
        port_to_bind: 8022,
    };
    client.connector.global_request(request, false).unwrap();
    client
        .wait(|event| matches!(event, Event::ForwardedChannelOpened { .. }))
        .await;
}

/// A filter that never decides.
struct Undecided;

impl ProxyFilter for Undecided {
    async fn authenticate(&mut self, _user: &str, _attempt: &AuthAttempt) -> Option<Upstream> {
        core::future::pending().await
    }
}

/// Round 8 bug: the login grace time was not counted while the filter decided on a login, or the upstream
/// agent answered.
#[tokio::test]
async fn the_login_grace_time_bounds_the_filter() {
    let mut config = common::proxy_config();
    config.login_grace_time = Some(Duration::from_millis(500));
    let (client_end, proxy_end) = tokio::io::duplex(64 * 1024);
    let session = tokio::spawn(relay(proxy_end, config, Undecided));
    let login = Client::connect_stream(client_end, alice());
    tokio::time::timeout(Duration::from_secs(60), login)
        .await
        .expect("the client is left waiting")
        .expect_err("no login");
    let error = session.await.unwrap().expect_err("expired").to_string();
    assert!(error.contains("grace"), "{error}");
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
    let mut open = Box::pin(client.open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into()));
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

/// Round 9 bug: what a client wrote right before it closed a channel was lost when the server had no window
/// left for it.
#[tokio::test]
async fn data_before_a_close_goes_through_the_proxy() {
    const LEN: usize = 5 << 20;
    let (report, mut reports) = mpsc::unbounded_channel();
    let mut received = 0;
    let (stream, _log) = proxied(move |_, event| {
        match event {
            ServerEvent::Data { data, .. } => {
                received += data.len();
                // Slower than the client.
                return Duration::from_micros(200);
            }
            ServerEvent::Closed(_) => {
                let _ = report.send(received);
            }
            _ => {}
        }
        Duration::ZERO
    });
    let mut client = SlowClient::login(stream, alice()).await;
    let channel = client.open_session().await;
    client.connector.exec(channel, "sink").unwrap();
    client.connector.send_data(channel, &vec![b'x'; LEN]).unwrap();
    client.connector.close_channel(channel).unwrap();
    client.wait(|event| matches!(event, Event::ChannelClosed(_))).await;
    let received = tokio::time::timeout(Duration::from_secs(60), reports.recv())
        .await
        .expect("the server's channel closes");
    assert_eq!(received, Some(LEN));
}

/// Writes fail once `broken` is set, as to a peer that left; what it sent before can still be read.
struct Unwritable {
    stream: DuplexStream,
    broken: std::sync::Arc<core::sync::atomic::AtomicBool>,
}

impl AsyncRead for Unwritable {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Unwritable {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.broken.load(core::sync::atomic::Ordering::SeqCst) {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A server that answers the first data with its last words, a while after the client cannot write any more.
fn last_words() -> Unwritable {
    let broken = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    let breaks = std::sync::Arc::clone(&broken);
    let stream = scripted(server_config(), move |server, event| {
        let ServerEvent::Data { channel, .. } = event else {
            return Duration::ZERO;
        };
        if breaks.swap(true, core::sync::atomic::Ordering::SeqCst) {
            return Duration::ZERO;
        }
        server.send_data(channel, b"last words").unwrap();
        server.exit_status(channel, 7).unwrap();
        server.close(channel).unwrap();
        Duration::from_millis(300)
    });
    Unwritable { stream, broken }
}

/// Has `client` write to a server that left meanwhile, and gives what it still reads.
async fn read_last_words(client: Client) -> Vec<u8> {
    let mut channel = client.open_session().await.unwrap();
    channel.exec("cat").await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
    writer.write_all(b"go").await.unwrap();
    writer.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Fails or not, depending on the moment.
    let _ = writer.write_all(b"more").await;
    let mut output = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(60), reader.read_to_end(&mut output)).await;
    assert!(read.is_ok(), "the connection never ends");
    output
}

/// Round 16 bug: a failed write ended the connection at once, so what the server had sent before it left was lost.
#[tokio::test]
async fn a_failed_write_leaves_what_the_server_sent() {
    let client = Client::connect_stream(last_words(), common::injected_config())
        .await
        .unwrap();
    assert_eq!(read_last_words(client).await, b"last words");
}

/// The same through the proxy.
#[tokio::test]
async fn a_failed_write_upstream_leaves_what_the_server_sent() {
    let filter = common::TestFilter {
        log: std::sync::Arc::default(),
        alice_key: None,
        upstream: Box::new(|| Some(Upstream::new(Box::new(last_words()), common::injected_config()))),
        recorders: std::collections::HashMap::new(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
    let client = Client::connect_stream(client_end, alice()).await.unwrap();
    assert_eq!(read_last_words(client).await, b"last words");
}

/// The same during the login: the server says why it hangs up, and the client could not even send its version.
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
    let stream = Unwritable {
        stream,
        broken: std::sync::Arc::new(true.into()),
    };
    let error = Client::connect_stream(stream, common::injected_config())
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("too many connections"), "{error}");
}

/// A server that takes nothing and does not leave either: the client gives up.
#[tokio::test]
async fn a_failed_write_does_not_wait_for_good() {
    let (stream, _server) = tokio::io::duplex(4096);
    let stream = Unwritable {
        stream,
        broken: std::sync::Arc::new(true.into()),
    };
    let connecting = Client::connect_stream(stream, common::injected_config());
    let error = tokio::time::timeout(Duration::from_secs(60), connecting)
        .await
        .expect("the client waits for good")
        .err()
        .unwrap();
    assert!(!error.to_string().is_empty());
}

/// Round 17 bug: the last output of a server that closes the channel while the program on this side still sends
/// was lost with the write that failed.
#[tokio::test]
async fn a_forward_keeps_the_last_output() {
    common::over_sockets(async || {
        const LENGTH: usize = 1_500_000;
        let client = connect(|server, event| {
            match event {
                ServerEvent::DirectTcpip { .. } => {}
                ServerEvent::Data { channel, .. } => {
                    server.send_data(channel, &vec![0; LENGTH]).expect("data");
                    server.close(channel).expect("close");
                }
                _ => {}
            }
            Duration::ZERO
        })
        .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let forward = client.forward_local(listener, "echo", 7);
        let mut program = tokio::net::TcpStream::connect(address).await?;
        program.write_all(b"go").await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = program.write_all(b"more").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut output = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), program.read_to_end(&mut output))
            .await
            .expect("the end")?;
        assert_eq!(output.len(), LENGTH);
        forward.abort();
        Ok(())
    })
    .await;
}

/// Round 17 bug: an interval of zero, which elsewhere means never, ended the connection after a few keepalives, and
/// one too long for the clock panicked.
#[tokio::test(start_paused = true)]
async fn keepalive_intervals_that_mean_never() {
    for interval in [Duration::ZERO, Duration::MAX] {
        let mut config = common::injected_config();
        config.keepalive_interval = Some(interval);
        config.keepalive_count_max = 0;
        let client = Client::connect_stream(scripted(server_config(), |_, _| Duration::ZERO), config)
            .await
            .expect("login");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let open = client.open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into());
        tokio::time::timeout(Duration::from_secs(60), open)
            .await
            .expect("an answer")
            .expect("the connection is still there");
    }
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

/// What a client asks for reaches a server that reads nothing (or is slower) only in the memory of the proxy, which had no
/// bound: channel data waits for the server's window, and requests for nothing.
#[tokio::test]
async fn requests_for_a_stalled_server_hold_the_client_back() {
    const MOST: usize = 48 << 20;

    let (stream, _) = proxied(|_, event| match event {
        ServerEvent::DirectTcpip { .. } => Duration::from_secs(3600),
        _ => Duration::ZERO,
    });
    let mut client = SlowClient::login(stream, alice()).await;
    client
        .connector
        .open_direct_tcpip("echo", 7, "198.51.100.7", 5555)
        .unwrap();
    client.send().await;
    let SlowClient { connector, mut stream } = client;
    let mut connector = connector;
    let taken = flood(&mut stream, MOST, || {
        let request = GlobalRequestKind::Other {
            name: "flood@example.com".to_owned(),
            data: vec![0; 128 * 1024],
        };
        connector.global_request(request, false).unwrap();
        connector.take_output()
    })
    .await;
    assert!(taken < MOST, "the proxy took {taken} bytes");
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
            request: GlobalRequestKind::Other {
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
    let mut config = common::injected_config();
    config.rekey_after_bytes = None;
    let _client = Client::connect_stream(client_end, config).await.expect("login");
    let taken = server.await.unwrap();
    assert!(taken < MOST, "the client took {taken} bytes");
}

/// The limit of forwards, which the configuration has, did nothing in the proxy. Those that wait for the server count.
#[tokio::test]
async fn forwards_have_a_limit() {
    let log = std::sync::Arc::new(std::sync::Mutex::new(common::ProxyLog::default()));
    let filter = common::TestFilter {
        log,
        alice_key: None,
        upstream: Box::new(|| {
            Some(Upstream::new(
                Box::new(scripted(server_config(), |_, _| Duration::ZERO)),
                common::injected_config(),
            ))
        }),
        recorders: std::collections::HashMap::new(),
    };
    let mut config = common::proxy_config();
    config.max_forwards = 2;
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(relay(proxy_end, config, filter));
    let mut client = SlowClient::login(client_end, alice()).await;
    let forward = |port| GlobalRequestKind::TcpipForward {
        address_to_bind: "localhost".to_owned(),
        port_to_bind: port,
    };
    let cancel = GlobalRequestKind::CancelTcpipForward {
        address_to_bind: "localhost".to_owned(),
        port_to_bind: 8001,
    };
    for (request, expected) in [
        (
            vec![forward(8001), forward(8002), forward(8003)],
            vec![true, true, false],
        ),
        (vec![cancel], vec![true]),
        (vec![forward(8004)], vec![true]),
    ] {
        for request in request {
            client.connector.global_request(request, true).unwrap();
        }
        for expected in expected {
            let answer = client
                .wait(|event| matches!(event, Event::GlobalRequestResult { .. }))
                .await;
            assert!(
                matches!(answer, Event::GlobalRequestResult { success, .. } if success == expected),
                "{answer:?}"
            );
        }
    }
}

/// The proxy remembers each request until the server answers it: with a server that reads and never answers, a client
/// could fill the memory.
#[tokio::test]
async fn requests_without_an_answer_have_a_limit() {
    for on_channel in [false, true] {
        let mut client = SlowClient::login(proxied_to_delegate(|_, _| {}), alice()).await;
        let channel = client.open_session().await;
        for _ in 0..2000 {
            if on_channel {
                let request = ChannelRequestKind::Env {
                    name: "NAME".to_owned(),
                    value: "value".to_owned(),
                };
                client.connector.channel_request(channel, request, true).unwrap();
            } else {
                let request = GlobalRequestKind::Other {
                    name: "ask@example.com".to_owned(),
                    data: Vec::new(),
                };
                client.connector.global_request(request, true).unwrap();
            }
        }
        client.send().await;
        let mut buf = vec![0u8; 64 * 1024];
        let error = loop {
            let n = tokio::time::timeout(Duration::from_secs(60), client.stream.read(&mut buf))
                .await
                .expect("an answer")
                .unwrap();
            assert_ne!(n, 0, "no reason was given");
            if let Err(e) = client.connector.receive(&buf[..n]) {
                break e;
            }
        };
        assert!(error.to_string().contains("too many requests"), "{error}");
    }
}

/// A slow link to the server: it takes a little, then nothing for a while.
struct SlowWrites {
    stream: DuplexStream,
    pause: Pin<Box<tokio::time::Sleep>>,
    delay: Duration,
}

impl SlowWrites {
    fn new(stream: DuplexStream, delay: Duration) -> Self {
        Self {
            stream,
            delay,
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
        let until = tokio::time::Instant::now() + self.delay;
        self.pause.as_mut().reset(until);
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
    SlowWrites::new(
        scripted(server_config(), move |server, event| {
            if let ServerEvent::Data { channel, data } = event {
                received += data.len();
                if received == UPLOAD {
                    server.send_data(channel, b"done").unwrap();
                }
            }
            Duration::ZERO
        }),
        Duration::from_millis(20),
    )
}

const UPLOAD: usize = 900_000;

/// Has `client` send [`UPLOAD`] bytes, and waits for the answer.
async fn upload(client: &Client) {
    let mut channel = client.open_session().await.unwrap();
    channel.exec("sink").await.unwrap();
    let mut stream = channel.into_stream();
    stream.write_all(&vec![0; UPLOAD]).await.unwrap();
    let mut answer = [0; 4];
    tokio::time::timeout(Duration::from_secs(120), stream.read_exact(&mut answer))
        .await
        .expect("an answer")
        .expect("the connection stays");
    assert_eq!(&answer, b"done");
}

fn with_keepalives() -> Config {
    let mut config = common::injected_config();
    config.keepalive_interval = Some(Duration::from_millis(400));
    config.keepalive_count_max = 3;
    config
}

/// Round 20 bug: the keepalives waited behind the data on a slow link, and counted as unanswered meanwhile.
#[tokio::test(start_paused = true)]
async fn keepalives_during_a_slow_upload() {
    let client = Client::connect_stream(patient_server(), with_keepalives())
        .await
        .unwrap();
    upload(&client).await;
}

/// The same between the proxy and the server.
#[tokio::test(start_paused = true)]
async fn keepalives_of_the_proxy_during_a_slow_upload() {
    let filter = common::TestFilter {
        log: std::sync::Arc::default(),
        alice_key: None,
        upstream: Box::new(|| Some(Upstream::new(Box::new(patient_server()), with_keepalives()))),
        recorders: std::collections::HashMap::new(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
    let client = Client::connect_stream(client_end, alice()).await.unwrap();
    upload(&client).await;
}

/// Round 20 bug: the proxy wrote its last output without reading, so what a client that left had sent did not get to a
/// server that answers before it reads on.
#[tokio::test(start_paused = true)]
async fn the_last_data_of_a_client_gets_to_a_server_that_answers() {
    const LENGTH: usize = 900_000;

    let (report, mut reports) = mpsc::unbounded_channel();
    let mut received = 0;
    let (stream, _) = proxied(move |server, event| match event {
        // The client is gone before the server reads any of its data.
        ServerEvent::Exec { .. } => Duration::from_secs(1),
        ServerEvent::Data { channel, data } => {
            received += data.len();
            // More than fits on the way back, but nothing once the proxy may have written all and left.
            if received < 580_000 {
                server.send_data(channel, &data).unwrap();
            }
            let _ = report.send(received);
            Duration::ZERO
        }
        _ => Duration::ZERO,
    });
    let mut client = SlowClient::login(stream, alice()).await;
    let channel = client.open_session().await;
    client.connector.exec(channel, "cat").unwrap();
    client.connector.send_data(channel, &vec![b'x'; LENGTH]).unwrap();
    client.connector.disconnect("bye").unwrap();
    client.send().await;
    let mut last = 0;
    while last < LENGTH {
        last = tokio::time::timeout(Duration::from_secs(60), reports.recv())
            .await
            .expect("the end")
            .unwrap_or_else(|| panic!("the server got {last} bytes only"));
    }
}

/// Round 20 bug: a failed write to the client ended the session at once, with what the client had still sent.
#[tokio::test]
async fn a_failed_write_downstream_leaves_what_the_client_sent() {
    let (report, mut reports) = mpsc::unbounded_channel();
    let filter = common::TestFilter {
        log: std::sync::Arc::default(),
        alice_key: None,
        upstream: Box::new(move || {
            let report = report.clone();
            let server = scripted(server_config(), move |server, event| {
                if let ServerEvent::Data { channel, data } = event {
                    server.send_data(channel, b"answer").unwrap();
                    let _ = report.send(data);
                }
                Duration::ZERO
            });
            Some(Upstream::new(Box::new(server), common::injected_config()))
        }),
        recorders: std::collections::HashMap::new(),
    };
    let (client_end, stream) = tokio::io::duplex(256 * 1024);
    let broken = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    let proxy_end = Unwritable {
        stream,
        broken: std::sync::Arc::clone(&broken),
    };
    tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
    let mut client = SlowClient::login(client_end, alice()).await;
    let channel = client.open_session().await;
    client.connector.exec(channel, "sink").unwrap();
    client
        .wait(|event| matches!(event, Event::ChannelRequestResult { .. }))
        .await;
    broken.store(true, core::sync::atomic::Ordering::SeqCst);
    for data in [b"first", b"later"] {
        client.connector.send_data(channel, data).unwrap();
        client.send().await;
        let received = tokio::time::timeout(Duration::from_secs(60), reports.recv())
            .await
            .expect("the data")
            .expect("the session ended");
        assert_eq!(received, data);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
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

/// The largest window, as PuTTY's: no data waits for it, only for the connection. A client that opened it and then read nothing
/// filled the memory of the proxy.
#[tokio::test]
async fn a_stalled_client_with_a_large_window_holds_the_server_back() {
    const LEN: usize = 48 << 20;

    let (stream, log) = proxied(|server, event| {
        if let ServerEvent::Exec { channel, .. } = event {
            server.send_data(channel, &vec![0; LEN]).unwrap();
        }
        Duration::ZERO
    });
    let mut client = SlowClient::login(stream, alice()).await;
    let channel = client.open_session().await;
    let adjust = ironssh_pdu::Message::ChannelWindowAdjust(ironssh_pdu::ChannelWindowAdjust {
        recipient_channel: 0,
        bytes_to_add: 0x7000_0000,
    });
    client
        .connector
        .send_raw_payload(&ironssh_pdu::encode_vec(&adjust).unwrap())
        .unwrap();
    client.connector.exec(channel, "flood").unwrap();
    client.send().await;
    let mut taken = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = log.lock().unwrap().to_client;
        if now != 0 && now == taken {
            break;
        }
        taken = now;
    }
    assert!(taken < 8 << 20, "the proxy took {taken} bytes");
}

/// The proxy answers the SFTP requests that the filter refuses. They never wait for the server: a client that takes no
/// answers could have any number of them wait for its window.
#[tokio::test]
async fn refusals_nobody_reads_are_bounded() {
    const LEN: usize = 16 << 20;

    let (stream, _) = proxied(|server, event| {
        if let ServerEvent::Data { channel, .. } = event {
            let version = Hello::init().encode_packet(packet_type::VERSION).unwrap();
            server.send_data(channel, &version).unwrap();
        }
        Duration::ZERO
    });
    let mut config = alice();
    config.auto_window_adjust = false;
    config.rekey_after_bytes = None;
    let mut client = SlowClient::login(stream, config).await;
    let channel = client.open_session().await;
    let subsystem = ChannelRequestKind::Subsystem {
        name: "sftp".to_owned(),
    };
    client.connector.channel_request(channel, subsystem, true).unwrap();
    client
        .wait(|event| matches!(event, Event::ChannelRequestResult { success: true, .. }))
        .await;
    let init = Hello::init().encode_packet(packet_type::INIT).unwrap();
    client.connector.send_data(channel, &init).unwrap();
    client.wait(|event| matches!(event, Event::ChannelData { .. })).await;
    let request = Request::Remove {
        path: "/protected".into(),
    };
    let request = request.encode_packet(7).unwrap();
    client
        .connector
        .send_data(channel, &request.repeat(LEN / request.len()))
        .unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        client.send().await;
        match tokio::time::timeout(Duration::from_secs(3), client.stream.read(&mut buf)).await {
            Ok(n) => client.connector.receive(&buf[..n.unwrap()]).unwrap(),
            Err(_) => break,
        }
    }
    let left = client.connector.pending_data(channel);
    assert!(left > LEN / 2, "the proxy took all but {left} bytes");
}

/// Reads nothing for `pause` before each read once the server `left`, and little at a time.
struct SlowReads {
    stream: DuplexStream,
    pause: Duration,
    left: std::sync::Arc<core::sync::atomic::AtomicBool>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for SlowReads {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.left.load(core::sync::atomic::Ordering::SeqCst) {
            let pause = self.pause;
            let timer = self.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(pause)));
            core::task::ready!(timer.as_mut().poll(cx));
        }
        core::task::ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        self.timer = None;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SlowReads {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A client that is still writing when the server leaves, and reads nothing until it is done, gets the last output, however
/// slow it is: it had five seconds in all, even while its data came in. It cannot go on like that for ever, though.
#[tokio::test(start_paused = true)]
async fn a_client_that_still_writes_gets_the_end() {
    for (pause, in_time) in [(200, true), (3000, false)] {
        let left = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let leaves = std::sync::Arc::clone(&left);
        let filter = common::TestFilter {
            log: std::sync::Arc::default(),
            alice_key: None,
            upstream: Box::new(move || {
                let leaves = std::sync::Arc::clone(&leaves);
                let server = scripted(server_config(), move |server, event| {
                    if let ServerEvent::Exec { channel, .. } = event {
                        server.send_data(channel, &[b'x'; 100_000]).unwrap();
                        server.close(channel).unwrap();
                        server
                            .disconnect(ironssh_pdu::DisconnectReason::BY_APPLICATION, "bye")
                            .unwrap();
                        leaves.store(true, core::sync::atomic::Ordering::SeqCst);
                    }
                    Duration::ZERO
                });
                Some(Upstream::new(Box::new(server), common::injected_config()))
            }),
            recorders: std::collections::HashMap::new(),
        };
        let (client_end, stream) = tokio::io::duplex(4096);
        let proxy_end = SlowReads {
            stream,
            pause: Duration::from_millis(pause),
            left,
            timer: None,
        };
        let proxy = tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
        let mut client = SlowClient::login(client_end, alice()).await;
        let channel = client.open_session().await;
        client.connector.exec(channel, "leave").unwrap();
        client.connector.send_data(channel, &[b'x'; 400_000]).unwrap();
        let output = client.connector.take_output();
        let written = client.stream.write_all(&output).await;
        assert_eq!(written.is_ok(), in_time, "{written:?}");
        if in_time {
            let mut length = 0;
            client
                .wait(|event| {
                    if let Event::ChannelData { data, .. } = event {
                        length += data.len();
                    }
                    matches!(event, Event::ChannelClosed(_))
                })
                .await;
            assert_eq!(length, 100_000);
        }
        drop(client);
        proxy.await.unwrap().unwrap();
    }
}

/// The server leaves while its last output waits for the window of the client: that got lost, as nothing that the client
/// sent counted any more. A client that never opens its window is left after a while.
#[tokio::test(start_paused = true)]
async fn the_end_waits_for_the_window_of_the_client() {
    // Twice this is more than a window.
    const LENGTH: usize = 1_500_000;

    for opened in [true, false] {
        let filter = common::TestFilter {
            log: std::sync::Arc::default(),
            alice_key: None,
            upstream: Box::new(|| {
                let server = scripted(server_config(), |server, event| {
                    match event {
                        ServerEvent::Exec { channel, .. } => server.send_data(channel, &vec![b'x'; LENGTH]).unwrap(),
                        ServerEvent::Data { channel, .. } => {
                            server.send_data(channel, &vec![b'x'; LENGTH]).unwrap();
                            server.close(channel).unwrap();
                            server
                                .disconnect(ironssh_pdu::DisconnectReason::BY_APPLICATION, "bye")
                                .unwrap();
                        }
                        _ => {}
                    }
                    Duration::ZERO
                });
                Some(Upstream::new(Box::new(server), common::injected_config()))
            }),
            recorders: std::collections::HashMap::new(),
        };
        let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
        let proxy = tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
        let mut config = alice();
        config.auto_window_adjust = false;
        let mut client = SlowClient::login(client_end, config).await;
        let channel = client.open_session().await;
        let mut length = 0;
        let mut count = |event: &Event| {
            if let Event::ChannelData { data, .. } = event {
                length += data.len();
            }
            length
        };
        client.connector.exec(channel, "leave").unwrap();
        client.wait(|event| count(event) >= LENGTH).await;
        client.connector.send_data(channel, b"more").unwrap();
        client.wait(|event| count(event) >= 2 << 20).await;
        // The proxy is at its end by then.
        let start = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(3)).await;
        if opened {
            client.connector.consume(channel, 2 << 20).unwrap();
            client
                .wait(|event| {
                    count(event);
                    matches!(event, Event::ChannelClosed(_))
                })
                .await;
            assert_eq!(length, 2 * LENGTH);
            drop(client);
        }
        proxy.await.unwrap().unwrap();
        let seconds = start.elapsed().as_secs();
        assert_eq!(seconds, if opened { 3 } else { 5 });
    }
}

/// A server on a slow link gets the last data of a client for as long as it goes on: it had five seconds in all. It
/// cannot go on like that for ever, though.
#[tokio::test(start_paused = true)]
async fn a_slow_server_gets_the_end() {
    for (delay, in_time) in [(200, true), (1000, false)] {
        let (report, mut reports) = mpsc::unbounded_channel();
        let server = scripted(server_config(), move |_, event| {
            if let ServerEvent::Data { data, .. } = event {
                let _ = report.send(data.len());
            }
            Duration::ZERO
        });
        let link = SlowWrites::new(server, Duration::from_millis(delay));
        let client = Client::connect_stream(link, common::injected_config()).await.unwrap();
        let mut channel = client.open_session().await.unwrap();
        channel.exec("cat").await.unwrap();
        channel.write(&vec![b'x'; UPLOAD]).await.unwrap();
        let start = tokio::time::Instant::now();
        client.disconnect().await.unwrap();
        let mut length = 0;
        while let Some(received) = reports.recv().await {
            length += received;
        }
        assert_eq!(length == UPLOAD, in_time, "{length}");
        let seconds = start.elapsed().as_secs();
        assert!(if in_time { seconds > 30 } else { seconds == 120 }, "{seconds}");
    }
}

/// The other way: the client leaves while its last data waits for the window of the server.
#[tokio::test(start_paused = true)]
async fn the_end_waits_for_the_window_of_the_server() {
    // More than a window.
    const LENGTH: usize = 1_500_000;
    const WINDOW: usize = 1 << 20;

    for opened in [true, false] {
        let (report, mut reports) = mpsc::unbounded_channel();
        let filter = common::TestFilter {
            log: std::sync::Arc::default(),
            alice_key: None,
            upstream: Box::new(move || {
                let mut config = server_config();
                config.auto_window_adjust = false;
                let report = report.clone();
                let mut received = 0;
                let server = scripted(config, move |server, event| {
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
                Some(Upstream::new(Box::new(server), common::injected_config()))
            }),
            recorders: std::collections::HashMap::new(),
        };
        let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
        let proxy = tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
        let mut client = SlowClient::login(client_end, alice()).await;
        let channel = client.open_session().await;
        let start = tokio::time::Instant::now();
        client.connector.exec(channel, "sink").unwrap();
        client.connector.send_data(channel, &vec![b'x'; LENGTH]).unwrap();
        client.send().await;
        let mut buf = vec![0u8; 64 * 1024];
        while client.connector.pending_data(channel) != 0 {
            let n = client.stream.read(&mut buf).await.unwrap();
            client.connector.receive(&buf[..n]).unwrap();
            client.send().await;
        }
        client.connector.disconnect("bye").unwrap();
        client.send().await;
        drop(client);
        proxy.await.unwrap().unwrap();
        assert_eq!(start.elapsed().as_secs(), if opened { 3 } else { 5 });
        let mut received = 0;
        while let Some(length) = reports.recv().await {
            received = length;
        }
        assert_eq!(received, if opened { LENGTH } else { WINDOW });
    }
}

/// Begins a call, and does not wait for it.
async fn give_up(call: impl Future) {
    let mut call = core::pin::pin!(call);
    core::future::poll_fn(|cx| {
        assert!(call.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

/// What was written during a key exchange goes out once it ends: a client that disconnected meanwhile dropped it.
#[tokio::test]
async fn a_disconnect_during_a_key_exchange_keeps_what_was_written() {
    for disconnects in [true, false] {
        let (report, mut reports) = mpsc::unbounded_channel();
        let client = connect(move |_, event| {
            if let ServerEvent::Data { data, .. } = event {
                let _ = report.send(data);
            }
            Duration::ZERO
        })
        .await;
        let channel = client
            .open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into())
            .await
            .unwrap();
        // The connection takes all of them at once: the server has not answered the first when it gets to the last.
        give_up(client.rekey()).await;
        give_up(channel.write(b"last words")).await;
        if disconnects {
            give_up(client.disconnect()).await;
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

/// The same for what waits for the window of the server, for as long as it goes on.
#[tokio::test(start_paused = true)]
async fn a_disconnect_waits_for_the_window_of_the_server() {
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
        let client = Client::connect_stream(stream, common::injected_config()).await.unwrap();
        let channel = client
            .open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into())
            .await
            .unwrap();
        let start = tokio::time::Instant::now();
        channel.write(&vec![b'x'; LENGTH]).await.unwrap();
        client.disconnect().await.unwrap();
        let mut received = 0;
        while let Some(length) = reports.recv().await {
            received = length;
        }
        assert_eq!(received, if opened { LENGTH } else { WINDOW });
        assert_eq!(start.elapsed().as_secs(), if opened { 3 } else { 5 });
    }
}

/// Puts something between a peer and `stream` that has a last word: once `stream` ended, it still sends something to the
/// peer, and reports whether the peer was there to take it. A socket that closed before resets the connection instead,
/// and drops what is still on its way to the other side.
fn last_word(stream: DuplexStream) -> (DuplexStream, tokio::sync::oneshot::Receiver<bool>) {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let (report, reported) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut inner_reader, mut inner_writer) = tokio::io::split(stream);
        let (mut reader, mut writer) = tokio::io::split(far);
        let forth = async {
            let _ = tokio::io::copy(&mut reader, &mut inner_writer).await;
            let _ = inner_writer.shutdown().await;
            core::future::pending::<()>().await;
        };
        tokio::select! {
            () = forth => {}
            _ = tokio::io::copy(&mut inner_reader, &mut writer) => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = report.send(writer.write_all(&[0; 1000]).await.is_ok());
    });
    (near, reported)
}

/// See [`the_last_data_gets_through_a_socket_to_a_server_that_answers`].
#[tokio::test(start_paused = true)]
async fn the_last_word_of_the_other_side_is_read() {
    let (stream, heard) = last_word(scripted(server_config(), |_, _| Duration::ZERO));
    let client = Client::connect_stream(stream, common::injected_config()).await.unwrap();
    client.disconnect().await.unwrap();
    assert!(heard.await.unwrap(), "the client closed at once");

    // The proxy, when the client leaves, and when the server does.
    for client_leaves in [true, false] {
        let (heard, mut heards) = mpsc::unbounded_channel();
        let filter = common::TestFilter {
            log: std::sync::Arc::default(),
            alice_key: None,
            upstream: Box::new(move || {
                let server = scripted(server_config(), |server, event| {
                    if matches!(event, ServerEvent::Exec { .. }) {
                        server
                            .disconnect(ironssh_pdu::DisconnectReason::BY_APPLICATION, "bye")
                            .unwrap();
                    }
                    Duration::ZERO
                });
                let stream = if client_leaves {
                    let (stream, reported) = last_word(server);
                    let _ = heard.send(reported);
                    stream
                } else {
                    server
                };
                Some(Upstream::new(Box::new(stream), common::injected_config()))
            }),
            recorders: std::collections::HashMap::new(),
        };
        let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
        let proxy = tokio::spawn(relay(proxy_end, common::proxy_config(), filter));
        let mut client = SlowClient::login(client_end, alice()).await;
        let channel = client.open_session().await;
        if client_leaves {
            client.connector.disconnect("bye").unwrap();
            client.send().await;
            assert!(heards.recv().await.unwrap().await.unwrap(), "the proxy closed at once");
        } else {
            client.connector.exec(channel, "bye").unwrap();
            client.send().await;
            let mut rest = Vec::new();
            client.stream.read_to_end(&mut rest).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            client
                .stream
                .write_all(&[0; 1000])
                .await
                .expect("the proxy closed at once");
        }
        drop(client);
        proxy.await.unwrap().unwrap();
    }
}

/// Live bug: the client closed the connection right after its last write. A socket then drops what is still on its way, as
/// soon as the server sends something: the lab's server got nothing of 3 MB that the client had written.
#[tokio::test]
async fn the_last_data_gets_through_a_socket_to_a_server_that_answers() {
    const LENGTH: usize = 900_000;

    common::over_sockets(async || {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (report, mut reports) = mpsc::unbounded_channel();
        let mut received = 0;
        serve_scripted(listener.accept().await?.0, server_config(), move |server, event| {
            let ServerEvent::Data { channel, data } = event else {
                return Duration::ZERO;
            };
            received += data.len();
            let _ = report.send(received);
            if server.send_data(channel, &data[..100]).is_err() {
                return Duration::ZERO;
            }
            Duration::from_millis(5)
        });
        let client = Client::connect_stream(stream, common::injected_config()).await.unwrap();
        let mut channel = client.open_session().await.unwrap();
        channel.exec("sink").await.unwrap();
        channel.write(&vec![b'x'; LENGTH]).await.unwrap();
        client.disconnect().await.unwrap();
        let mut last = 0;
        while let Some(length) = reports.recv().await {
            last = length;
        }
        assert_eq!(last, LENGTH);
        Ok(())
    })
    .await;
}
