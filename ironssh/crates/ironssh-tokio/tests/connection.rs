//! How a connection ends, and what becomes of calls given up half-way, against a server scripted per test.

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "test code")]

mod common;

use std::time::Duration;

use ironssh_connector::{ConnectorResult, ServerConfig, ServerConnector, ServerEvent};
use ironssh_pdu::{ChannelRequestKind, DisconnectReason};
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
    tokio::time::timeout(Duration::from_secs(5), closes.recv())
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
        let (channel, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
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
    tokio::time::timeout(Duration::from_secs(5), server_end.read_to_end(&mut received))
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

/// Round 5 bug: while one destination took its time to answer, `forward_local` served no other connection.
#[tokio::test]
async fn a_slow_destination_does_not_hold_other_forwards() {
    let mut config = common::server_config(&[]);
    config.delegate = true;
    let mut opened = 0;
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve_with(server_end, config, move |server, event| {
        match event {
            ServerEvent::AuthRequest { .. } => server.accept_auth()?,
            ServerEvent::ChannelOpenRequest { channel, .. } => {
                opened += 1;
                // The first is never answered.
                if opened > 1 {
                    server.accept_channel(channel)?;
                    server.send_data(channel, b"hi")?;
                    server.close(channel)?;
                }
            }
            _ => {}
        }
        Ok(true)
    }));
    let client = Client::connect_stream(client_end, password_config())
        .await
        .expect("connect");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let task = client.forward_local(listener, "slow", 80);
    let _first = tokio::net::TcpStream::connect(address).await.expect("connect");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = tokio::net::TcpStream::connect(address).await.expect("connect");
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut received))
        .await
        .expect("held back by the first")
        .expect("read");
    assert_eq!(received, b"hi");
    task.abort();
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
    let (echoed, ()) = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(echoed, written) })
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
