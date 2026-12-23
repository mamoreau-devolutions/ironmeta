//! How a connection ends, and what becomes of calls given up half-way, against a server scripted per test.

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "test code")]

mod common;

use std::time::Duration;

use ironssh_connector::{ClientConnector, ConnectorResult, Event, ServerConfig, ServerConnector, ServerEvent};
use ironssh_pdu::{ChannelRequestKind, ChannelType, DisconnectReason};
use ironssh_tokio::proxy::Upstream;
use ironssh_tokio::{Agent, AuthMethodKind, Client, Config, ConnectorError, Credentials, HostKeyPolicy, TokioError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

fn password_config() -> Config {
    Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny)
}

/// Serves one connection: `handle` gets each event, and `false` from it closes the stream once the output is
/// written, all in one piece.
async fn serve<H>(stream: DuplexStream, handle: H)
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> ConnectorResult<bool>,
{
    serve_with(stream, common::server_config(&[]), handle).await;
}

async fn serve_with<H>(mut stream: DuplexStream, config: ServerConfig, mut handle: H)
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> ConnectorResult<bool>,
{
    let mut server = ServerConnector::new(config).expect("server");
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut open = true;
        while let Some(event) = server.poll_event() {
            open &= handle(&mut server, event).expect("script");
        }
        if stream.write_all(&server.take_output()).await.is_err() || !open {
            return;
        }
        match stream.read(&mut buf).await {
            Ok(n) if n > 0 && server.receive(&buf[..n]).is_ok() => {}
            _ => return,
        }
    }
}

async fn connect<H>(handle: H) -> Client
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> ConnectorResult<bool> + Send + 'static,
{
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve(server_end, handle));
    Client::connect_stream(client_end, password_config())
        .await
        .expect("connect")
}

/// Round 4 bug: what the server sent right before its disconnect, in the same segment, was lost.
#[tokio::test]
async fn the_output_before_a_disconnect_is_delivered() {
    let client = connect(|server, event| {
        if let ServerEvent::Exec { channel, .. } = event {
            server.send_data(channel, b"last words\n")?;
            server.exit_status(channel, 3)?;
            server.close(channel)?;
            server.disconnect(DisconnectReason::BY_APPLICATION, "bye")?;
            return Ok(false);
        }
        Ok(true)
    })
    .await;
    let output = client.exec("anything").await.expect("exec");
    assert_eq!(output.stdout, b"last words\n");
    assert_eq!(output.exit_status, Some(3));
}

/// The same through the proxy.
#[tokio::test]
async fn the_output_before_a_disconnect_passes_the_proxy() {
    let upstream = || {
        let (proxy_end, server_end) = tokio::io::duplex(256 * 1024);
        tokio::spawn(serve(server_end, |server, event| {
            if let ServerEvent::Exec { channel, .. } = event {
                server.send_data(channel, b"last words\n")?;
                server.exit_status(channel, 3)?;
                server.close(channel)?;
                server.disconnect(DisconnectReason::BY_APPLICATION, "bye")?;
                return Ok(false);
            }
            Ok(true)
        }));
        Some(Upstream::new(Box::new(proxy_end), common::injected_config()))
    };
    let alice = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    let (client, _log) = common::connect_through_proxy_to(alice, Box::new(upstream), None).await;
    let output = client.expect("login").exec("anything").await.expect("exec");
    assert_eq!(output.stdout, b"last words\n");
    assert_eq!(output.exit_status, Some(3));
}

/// Round 4 bug: a connection lost in the middle of a stream read as its end, as if nothing were missing.
#[tokio::test]
async fn a_lost_connection_is_not_the_end_of_the_stream() {
    let client = connect(|server, event| {
        if let ServerEvent::Exec { channel, .. } = event {
            server.send_data(channel, b"the first half")?;
            return Ok(false);
        }
        Ok(true)
    })
    .await;
    let mut channel = client.open_session().await.expect("session");
    let mut received = Vec::new();
    // The answer to `exec` may already be lost with the connection.
    let _ = channel.exec("send").await;
    channel
        .into_stream()
        .read_to_end(&mut received)
        .await
        .expect_err("the stream has no end");
}

/// Round 4 bug: a channel whose opening was given up (a timeout) stayed open on the server once confirmed.
#[tokio::test]
async fn a_channel_nobody_waits_for_is_closed() {
    let (closed, mut closes) = tokio::sync::mpsc::unbounded_channel();
    let mut waiting = None;
    let client = connect(move |server, event| {
        match event {
            ServerEvent::DirectTcpip { channel, .. } => waiting = Some(channel),
            ServerEvent::Exec { channel, .. } => {
                server.send_data(channel, b"done")?;
                server.close(channel)?;
            }
            ServerEvent::Closed(channel) if waiting == Some(channel) => {
                let _ = closed.send(());
            }
            _ => {}
        }
        Ok(true)
    })
    .await;
    // Given up before the driver sends anything: the reply is dropped before the confirmation arrives.
    {
        let open = client.open_direct_tcpip("echo", 7, ([127, 0, 0, 1], 1).into());
        tokio::pin!(open);
        let polled = futures_poll_once(open.as_mut()).await;
        assert!(polled.is_none(), "opened at once");
    }
    client.exec("sync").await.expect("exec");
    tokio::time::timeout(Duration::from_secs(60), closes.recv())
        .await
        .expect("the channel stays open")
        .expect("server");
}

/// Polls `future` once.
async fn futures_poll_once<F: Future + Unpin>(mut future: F) -> Option<F::Output> {
    core::future::poll_fn(|cx| {
        core::task::Poll::Ready(match core::pin::Pin::new(&mut future).poll(cx) {
            core::task::Poll::Ready(output) => Some(output),
            core::task::Poll::Pending => None,
        })
    })
    .await
}

/// Round 4 bug: remote forwardings were told apart by port only, so the connections to one address went to
/// the listener of the other.
#[tokio::test]
async fn one_port_forwarded_on_two_addresses() {
    let mut forwards = Vec::new();
    let client = connect(move |server, event| {
        match event {
            ServerEvent::TcpipForward { address, port } => forwards.push((address, port)),
            // Both forwardings are up: connect to each.
            ServerEvent::Exec { channel, .. } => {
                for (address, port) in &forwards {
                    let forwarded = server.open_forwarded(address, *port, "198.51.100.7", 5555)?;
                    server.send_data(forwarded, address.as_bytes())?;
                    server.close(forwarded)?;
                }
                server.close(channel)?;
            }
            _ => {}
        }
        Ok(true)
    })
    .await;
    let mut first = client.forward_remote("10.0.0.1", 8080).await.expect("first");
    let mut second = client.forward_remote("10.0.0.2", 8080).await.expect("second");
    client.exec("connect").await.expect("exec");
    for (listener, address) in [(&mut first, "10.0.0.1"), (&mut second, "10.0.0.2")] {
        let (channel, _) = tokio::time::timeout(Duration::from_secs(60), listener.accept())
            .await
            .expect("nothing for this address")
            .expect("connected");
        let mut received = String::new();
        channel.into_stream().read_to_string(&mut received).await.expect("read");
        assert_eq!(received, address);
    }
}

/// Round 5 bug: a `connect` given up (a timeout) left its task and its connection to a silent server behind.
#[tokio::test]
async fn a_connect_given_up_ends_the_connection() {
    let (client_end, mut server_end) = tokio::io::duplex(1024);
    let connecting = Client::connect_stream(client_end, password_config());
    tokio::time::timeout(Duration::from_millis(50), connecting)
        .await
        .expect_err("a silent server");
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), server_end.read_to_end(&mut received))
        .await
        .expect("the connection stays open")
        .expect("read");
}

/// Round 5 bug: the answer to a request given up was taken for the answer to the next one.
#[tokio::test]
async fn an_answer_goes_to_its_own_request() {
    let client = connect(|server, event| {
        if let ServerEvent::Exec { channel, .. } = event {
            server.close(channel)?;
        }
        Ok(true)
    })
    .await;
    let mut channel = client.open_session().await.expect("session");
    {
        // The server refuses it.
        let unknown = ChannelRequestKind::Other {
            name: "unknown@test".to_owned(),
            data: Vec::new(),
        };
        let request = channel.request(unknown, true);
        tokio::pin!(request);
        assert!(futures_poll_once(request.as_mut()).await.is_none(), "answered at once");
    }
    channel.exec("accepted").await.expect("the answer to exec");
}

/// Round 5 bug: while one destination took its time to answer, `forward_local` served no other connection. The channel of
/// `fast` is only answered once that of `slow`, which never is, was asked for too: whichever comes first, both wait at once.
#[tokio::test]
async fn a_slow_destination_does_not_hold_other_forwards() {
    for is_slow_first in [true, false] {
        common::over_sockets(async || {
            // Told apart by their ports: the system may hold a connection up on its way, for seconds.
            let fast = tokio::net::TcpSocket::new_v4()?;
            let slow = tokio::net::TcpSocket::new_v4()?;
            for socket in [&fast, &slow] {
                socket.bind(([127, 0, 0, 1], 0).into())?;
            }
            let fast_port = u32::from(fast.local_addr()?.port());
            let mut config = common::server_config(&[]);
            config.delegate = true;
            let (asked, mut asked_ports) = tokio::sync::mpsc::unbounded_channel();
            let mut fast_channel = None;
            let mut is_slow_asked = false;
            let (client_end, server_end) = tokio::io::duplex(256 * 1024);
            tokio::spawn(serve_with(server_end, config, move |server, event| {
                match event {
                    ServerEvent::AuthRequest { .. } => server.accept_auth()?,
                    ServerEvent::ChannelOpenRequest {
                        channel,
                        channel_type: ChannelType::DirectTcpip { originator_port, .. },
                    } => {
                        if originator_port == fast_port {
                            fast_channel = Some(channel);
                        } else {
                            is_slow_asked = true;
                        }
                        if is_slow_asked && let Some(channel) = fast_channel.take() {
                            server.accept_channel(channel)?;
                            server.send_data(channel, b"hi")?;
                            server.close(channel)?;
                        }
                        let _ = asked.send(originator_port);
                    }
                    _ => {}
                }
                Ok(true)
            }));
            let client = Client::connect_stream(client_end, password_config())
                .await
                .expect("connect");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let task = client.forward_local(listener, "slow", 80);
            let (first, second) = if is_slow_first { (slow, fast) } else { (fast, slow) };
            let mut streams = Vec::new();
            for socket in [first, second] {
                let port = u32::from(socket.local_addr()?.port());
                streams.push(socket.connect(address).await?);
                // Again if the system lost it, but a forwarding that holds it back does so each time.
                let asked = tokio::time::timeout(Duration::from_secs(10), asked_ports.recv())
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "no channel for it"))?;
                assert_eq!(asked, Some(port));
            }

            // Not until the end, which the system may lose as well: `stream::join` has its tests, without sockets.
            let mut received = [0; 2];
            tokio::time::timeout(
                Duration::from_secs(60),
                streams[usize::from(is_slow_first)].read_exact(&mut received),
            )
            .await
            .expect("held back by the other")?;
            assert_eq!(&received, b"hi");
            task.abort();
            Ok(())
        })
        .await;
    }
}

fn alice() -> Config {
    let mut config = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

/// Round 5 bug: the proxy wrote to one side without reading it, so with a server that writes before it reads
/// again, each waited for the other for good.
#[tokio::test]
async fn the_proxy_reads_while_it_writes() {
    const LEN: usize = 1 << 20;
    let upstream = || {
        // Less than what goes each way at once.
        let (proxy_end, server_end) = tokio::io::duplex(4096);
        tokio::spawn(serve(server_end, |server, event| {
            match event {
                ServerEvent::Data { channel, data } => server.send_data(channel, &data)?,
                ServerEvent::Eof(channel) => server.close(channel)?,
                _ => {}
            }
            Ok(true)
        }));
        Some(Upstream::new(Box::new(proxy_end), common::injected_config()))
    };
    let (client, _log) = common::connect_through_proxy_to(alice(), Box::new(upstream), None).await;
    let mut channel = client.expect("login").open_session().await.expect("session");
    channel.exec("echo everything").await.expect("exec");
    let (mut read, mut write) = tokio::io::split(channel.into_stream());
    let echoed = async {
        let mut echoed = Vec::new();
        read.read_to_end(&mut echoed).await.expect("read");
        echoed.len()
    };
    let written = async {
        write.write_all(&vec![7; LEN]).await.expect("write");
        write.shutdown().await.expect("eof");
    };
    let (echoed, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(echoed, written) })
        .await
        .expect("blocked");
    assert_eq!(echoed, LEN);
}

/// Round 5 bug: an agent for the upstream login that did not answer ended the client's connection; like any
/// other upstream failure, it only refuses the login.
#[tokio::test]
async fn a_broken_upstream_agent_refuses_the_login() {
    let upstream = || {
        let (agent, _) = tokio::io::duplex(64);
        let mut upstream = Upstream::new(
            Box::new(common::spawn_server(common::server_config(&[]))),
            common::injected_config(),
        );
        upstream.agent = Some(Agent::new(agent));
        Some(upstream)
    };
    let (client, log) = common::connect_through_proxy_to(alice(), Box::new(upstream), None).await;
    let error = client.expect_err("no agent");
    assert!(
        matches!(
            error,
            TokioError::Connector(ConnectorError::AuthenticationFailed { .. })
        ),
        "{error}"
    );
    assert_eq!(log.lock().expect("log").upstream_failures.len(), 1);
}

/// Round 5 bug: the proxy dropped the connection without the disconnect message that says why.
#[tokio::test]
async fn the_proxy_says_why_it_disconnects() {
    let mut proxy = common::proxy_config();
    proxy.max_auth_tries = 1;
    let mut wrong = alice();
    wrong.credentials = Credentials::password("alice", "wrong");
    let (client, _log) = common::connect_through_proxy_with(wrong, Box::new(|| None), None, proxy).await;
    let error = client.expect_err("wrong password");
    assert!(
        matches!(&error, TokioError::Connector(ConnectorError::Disconnected { description, .. })
            if description.contains("too many authentication failures")),
        "{error}"
    );
}

/// Both legs of the proxy prefer post-quantum key exchange without being told to: the client's negotiates
/// it, and the upstream one asks for it first.
#[tokio::test]
async fn both_proxy_legs_are_post_quantum_by_default() {
    let expected = ironssh_connector::Algorithms::default().kex;
    let (client, _log) = common::connect_through_proxy(alice(), None, None).await;
    assert_eq!(client.expect("login").info().negotiated.kex_name, expected[0]);

    let offer = expected.join(",");
    let (sender, mut offers) = tokio::sync::mpsc::unbounded_channel();
    let upstream = move || {
        let offer = offer.clone();
        let (proxy_end, mut server_end) = tokio::io::duplex(64 * 1024);
        let sender = sender.clone();
        tokio::spawn(async move {
            server_end.write_all(b"SSH-2.0-test\r\n").await.expect("write");
            // The proxy's identification line and `KEXINIT`, in the clear.
            let mut received = Vec::new();
            loop {
                let mut buf = [0u8; 4096];
                let n = server_end.read(&mut buf).await.expect("read");
                assert_ne!(n, 0, "closed before its KEXINIT");
                received.extend_from_slice(&buf[..n]);
                let at = received
                    .windows(offer.len())
                    .position(|window| window == offer.as_bytes());
                if let Some(at) = at {
                    assert_ne!(received.get(at - 1), Some(&b','), "a method before the default list");
                    let _ = sender.send(());
                    return;
                }
            }
        });
        Some(Upstream::new(Box::new(proxy_end), common::injected_config()))
    };
    let (client, _log) = common::connect_through_proxy_to(alice(), Box::new(upstream), None).await;
    client.expect_err("the server left");
    assert_eq!(
        offers.recv().await,
        Some(()),
        "the proxy did not offer the default list"
    );
}

/// Each leg of the proxy with a peer of OpenSSH before 9.9, whose only post-quantum method is sntrup761, then
/// with one that has classical methods only.
#[tokio::test]
async fn proxy_legs_with_older_peers() {
    let sntrup = "sntrup761x25519-sha512@openssh.com";
    let classical = ["curve25519-sha256", "ecdh-sha2-nistp256"].map(str::to_owned);
    for (peer, expected) in [
        ([&[sntrup.to_owned()], &classical[..]].concat(), sntrup),
        (vec!["sntrup761x25519-sha512".to_owned()], "sntrup761x25519-sha512"),
        (classical.to_vec(), "curve25519-sha256"),
    ] {
        // The client's leg.
        let mut client = alice();
        client.algorithms.kex = peer.clone();
        let (client, _log) = common::connect_through_proxy(client, None, None).await;
        let client = client.expect("login");
        assert_eq!(client.info().negotiated.kex_name, expected);
        assert_eq!(client.exec("echo ok").await.expect("exec").stdout, b"ok\n");

        // The upstream leg: the server has nothing else, so the login shows the method worked.
        let expected = expected.to_owned();
        let upstream = move || {
            let mut server = common::server_config(&[]);
            server.algorithms.kex = vec![expected.clone()];
            Some(Upstream::new(
                Box::new(common::spawn_server_with(server, None)),
                common::injected_config(),
            ))
        };
        let (client, _log) = common::connect_through_proxy_to(alice(), Box::new(upstream), None).await;
        let client = client.expect("login");
        assert_eq!(client.exec("echo ok").await.expect("exec").stdout, b"ok\n");
    }
}

/// Round 14 bug: once its handles were gone, the client wrote its last output without reading, so with a server
/// that writes before it reads again, each waited for the other for good, and the connection stayed open.
#[tokio::test]
async fn the_end_of_a_connection_waits_for_nobody() {
    // Less than what goes each way at once.
    let (client_end, server_end) = tokio::io::duplex(4096);
    let server = tokio::spawn(serve(server_end, |server, event| {
        if let ServerEvent::Exec { channel, .. } = event {
            server.send_data(channel, &vec![0; 1 << 20])?;
        }
        Ok(true)
    }));
    let client = Client::connect_stream(client_end, password_config())
        .await
        .expect("connect");
    let mut channel = client.open_session().await.expect("session");
    channel.exec("cat").await.expect("exec");
    channel.write(&vec![0; 1 << 19]).await.expect("write");
    drop(channel);
    drop(client);
    tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .expect("still open")
        .expect("server");
}

/// A login to the proxy of a client driven by hand, whose messages can be anything, and the proxy's log.
async fn raw_proxy_client<H>(handle: H) -> (RawClient, std::sync::Arc<std::sync::Mutex<common::ProxyLog>>)
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> ConnectorResult<bool> + Clone + Send + 'static,
{
    let log = std::sync::Arc::new(std::sync::Mutex::new(common::ProxyLog::default()));
    let filter = common::TestFilter {
        log: std::sync::Arc::clone(&log),
        alice_key: None,
        upstream: Box::new(move || {
            let (proxy_end, server_end) = tokio::io::duplex(64 * 1024);
            tokio::spawn(serve(server_end, handle.clone()));
            Some(Upstream::new(Box::new(proxy_end), common::injected_config()))
        }),
        recorders: std::collections::HashMap::new(),
    };
    let (stream, proxy_end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(ironssh_tokio::proxy::relay(proxy_end, common::proxy_config(), filter));
    let mut client = RawClient {
        connector: ClientConnector::new(alice()).expect("client"),
        stream,
    };
    client.until(|event| *event == Event::Authenticated).await;
    (client, log)
}

struct RawClient {
    connector: ClientConnector,
    stream: DuplexStream,
}

impl RawClient {
    fn send(&mut self, message: &ironssh_pdu::Message) {
        let payload = ironssh_pdu::encode_vec(message).expect("encode");
        self.connector.send_raw_payload(&payload).expect("send");
    }

    /// Runs the connection until the event `last`, and returns the events up to it.
    async fn until(&mut self, last: impl Fn(&Event) -> bool) -> Vec<Event> {
        let mut events = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            while let Some(event) = self.connector.poll_event() {
                let done = last(&event);
                events.push(event);
                if done {
                    return events;
                }
            }
            let output = self.connector.take_output();
            self.stream.write_all(&output).await.expect("write");
            let read = tokio::time::timeout(Duration::from_secs(60), self.stream.read(&mut buf));
            let n = read.await.expect("no answer").expect("read");
            assert_ne!(n, 0, "closed");
            self.connector.receive(&buf[..n]).expect("receive");
        }
    }
}

/// Round 14 bug: the proxy passed a client's extended data on as standard input; servers drop it.
#[tokio::test]
async fn extended_data_is_not_input_through_the_proxy() {
    let (mut client, _log) = raw_proxy_client(|server, event| {
        match event {
            ServerEvent::Data { channel, data } => server.send_data(channel, &data)?,
            ServerEvent::Eof(channel) => server.close(channel)?,
            _ => {}
        }
        Ok(true)
    })
    .await;
    let channel = client.connector.open_session().expect("open");
    client.until(|event| matches!(event, Event::ChannelOpened(_))).await;
    client.send(&ironssh_pdu::Message::ChannelExtendedData(
        ironssh_pdu::ChannelExtendedData {
            recipient_channel: 0,
            data_type_code: 1,
            data: b"no input ".to_vec(),
        },
    ));
    client.connector.send_data(channel, b"input").expect("data");
    client.connector.send_eof(channel).expect("eof");
    let events = client.until(|event| matches!(event, Event::ChannelClosed(_))).await;
    let echoed: Vec<u8> = events
        .into_iter()
        .filter_map(|event| match event {
            Event::ChannelData { data, .. } => Some(data),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(echoed, b"input");
}

/// Round 14 bug: the filter heard that a channel closed without having heard of it, when the client refused what
/// the server opened (and of its data before the channel, when the client was slow to confirm it).
#[tokio::test]
async fn the_filter_hears_of_a_channel_before_its_end() {
    let (closed, mut closed_channels) = tokio::sync::mpsc::unbounded_channel();
    let (mut client, log) = raw_proxy_client(move |server, event| {
        match event {
            ServerEvent::TcpipForward { address, port } => {
                server.open_forwarded(&address, port, "198.51.100.7", 5555)?;
            }
            ServerEvent::Closed(_) => {
                let _ = closed.send(());
            }
            _ => {}
        }
        Ok(true)
    })
    .await;
    // The connector does not know of this one, and refuses its channels.
    client.send(&ironssh_pdu::Message::GlobalRequest(ironssh_pdu::GlobalRequest {
        want_reply: false,
        request: ironssh_pdu::GlobalRequestKind::TcpipForward {
            address_to_bind: "localhost".to_owned(),
            port_to_bind: 8080,
        },
    }));
    tokio::select! {
        _ = client.until(|_| false) => {}
        closed = closed_channels.recv() => closed.expect("closed"),
    }
    // The upstream close may be answered before the proxy forgets the channel.
    for _ in 0..10_000 {
        if log.lock().expect("log").closed > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let log = log.lock().expect("log");
    assert_eq!((log.opened.len(), log.closed), (1, 1), "{:?}", log.opened);
}
