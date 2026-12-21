//! How a connection ends, and what becomes of calls given up half-way, against a server scripted per test.

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "test code")]

mod common;

use std::time::Duration;

use ironssh_connector::{ConnectorResult, ServerConnector, ServerEvent};
use ironssh_pdu::DisconnectReason;
use ironssh_tokio::{Client, Config, Credentials, HostKeyPolicy};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

fn password_config() -> Config {
    Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny)
}

/// Serves one connection: `handle` gets each event, and `false` from it closes the stream once the output is
/// written, all in one piece.
async fn serve<H>(mut stream: DuplexStream, mut handle: H)
where
    H: FnMut(&mut ServerConnector, ServerEvent) -> ConnectorResult<bool>,
{
    let mut server = ServerConnector::new(common::server_config(&[])).expect("server");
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
        Some(ironssh_tokio::proxy::Upstream::new(
            Box::new(proxy_end),
            common::injected_config(),
        ))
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
